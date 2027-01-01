// SPDX-License-Identifier: Apache-2.0

//! The ESAPI's commands atomos sends, each a method of the [`Context`] by
//! the command's name in TPM 2.0 Part 3, its handles the context's objects,
//! its structures built and read by `libtss2-mu` and by their fields.

use core::ptr::{self, NonNull};

use super::{
    Context, Object, Release, Sized2b, Verified, entity, ffi, handles, id, octet, public, sessions,
    wiped,
};
use crate::{Attested, Auth, Capability, Entity, Error, Scheme, SessionKind, Signature, Time};

/// A structure of TPM 2.0 that is plain data -- integers, byte arrays and
/// unions and structures of them --, for which all-zero bytes are a value.
pub(super) trait Plain: Copy {}

// The structures this binding builds field by field, and the sized buffers
// (`super::Sized2b`) it fills.
impl Plain for ffi::TPM2B_NV_PUBLIC {}
impl Plain for ffi::TPM2B_PUBLIC {}
impl Plain for ffi::TPM2B_SENSITIVE_CREATE {}
impl Plain for ffi::TPML_DIGEST {}
impl Plain for ffi::TPML_PCR_SELECTION {}
impl Plain for ffi::TPMS_ECC_PARMS {}
impl Plain for ffi::TPMS_KEYEDHASH_PARMS {}
impl Plain for ffi::TPMS_NV_PUBLIC {}
impl Plain for ffi::TPMS_RSA_PARMS {}
impl Plain for ffi::TPMT_PUBLIC {}
impl Plain for ffi::TPMT_PUBLIC_PARMS {}
impl Plain for ffi::TPMT_SIGNATURE {}
impl Plain for ffi::TPMT_SIG_SCHEME {}
impl Plain for ffi::TPMT_SYM_DEF {}
impl Plain for ffi::TPMT_TK_HASHCHECK {}
impl Plain for ffi::TPMT_TK_VERIFIED {}

/// A `T` of all-zero bytes, to be filled field by field.
pub(super) fn zeroed<T: Plain>() -> T {
    // SAFETY: TS-4: `T` is one of the header's plain structures, for which
    // all-zero bytes are a value of every field (its `Plain` above).
    unsafe { core::mem::MaybeUninit::<T>::zeroed().assume_init() }
}

/// The SHA-256 bank's or another's selection of `pcrs` (`TPML_PCR_SELECTION`
/// of one bank).
fn selection(hash: u16, pcrs: &[u8]) -> Result<ffi::TPML_PCR_SELECTION, Error> {
    let mut list: ffi::TPML_PCR_SELECTION = zeroed();
    let bank = list
        .pcrSelections
        .first_mut()
        .ok_or_else(|| unfit("TPML_PCR_SELECTION", 1, 0))?;
    bank.hash = hash;
    bank.sizeofSelect = 3;
    for &pcr in pcrs {
        let unfitting = || unfit("TPMS_PCR_SELECTION", usize::from(pcr) + 1, 24);
        if pcr >= 24 {
            return Err(unfitting());
        }
        let byte = bank
            .pcrSelect
            .get_mut(usize::from(pcr / 8))
            .ok_or_else(unfitting)?;
        *byte |= 1 << (pcr % 8);
    }
    list.count = 1;
    Ok(list)
}

/// [`Error::Unfit`] of `what`.
fn unfit(what: &'static str, length: usize, most: usize) -> Error {
    Error::Unfit { what, length, most }
}

/// The ESAPI's `TPM2_SE` of `kind`.
fn session_type(kind: SessionKind) -> ffi::TPM2_SE {
    match kind {
        SessionKind::Hmac => octet(ffi::TPM2_SE_HMAC),
        SessionKind::Policy => octet(ffi::TPM2_SE_POLICY),
        SessionKind::Trial => octet(ffi::TPM2_SE_TRIAL),
    }
}

/// An output the ESAPI allocated at `pointer`, taken over by its owner `O`
/// once its call answered success (TS-5): `None` where it wrote none.
fn owned<O: Output>(pointer: *mut O::Target) -> Option<O> {
    NonNull::new(pointer).map(|written| {
        // SAFETY: TS-5: the call answered success and allocated the output
        // for its caller, whose one owner this is.
        unsafe { O::taken(written) }
    })
}

/// The output the ESAPI must have allocated, or the call's failure.
fn written<T>(call: &'static str, output: Option<T>) -> Result<T, Error> {
    output.ok_or_else(|| {
        Error::Failed(atomos_foreign::Failure::new(
            call,
            0,
            "answered success and wrote no output",
        ))
    })
}

impl Context {
    /// The persistent object or NV index at the TPM handle `handle`, read
    /// from the TPM (`Esys_TR_FromTPMPublic`, which sends
    /// `TPM2_ReadPublic` or `TPM2_NV_ReadPublic`), its handle closed when it
    /// is dropped.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`], among it the TPM's `TPM_RC_HANDLE` where it holds
    /// nothing there.
    pub fn tr_from_tpm_public(&self, handle: u32) -> Result<Object<'_>, Error> {
        let mut object = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        let none = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        // SAFETY: TS-2, TS-4: the context is live; the handle written into a
        // local.
        let answered = unsafe {
            ffi::Esys_TR_FromTPMPublic(self.esys(), handle, none, none, none, &raw mut object)
        };
        self.checked("Esys_TR_FromTPMPublic", answered)?;
        Ok(self.object(object, Release::Close))
    }

    /// The authorization value `value` set for `entity`, for the commands
    /// that follow (`Esys_TR_SetAuth`).
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for a value longer than a digest; [`Error::Failed`]
    /// for a handle the context does not hold.
    pub fn tr_set_auth(&self, entity: Entity<'_>, value: &[u8]) -> Result<(), Error> {
        let mut auth = ffi::TPM2B_AUTH::of(value)?;
        let answered =
            // SAFETY: TS-2, TS-4: the context is live; the value borrowed for
            // the call, which copies it.
            unsafe { ffi::Esys_TR_SetAuth(self.esys(), super::entity(entity), &raw const auth) };
        atomos_secret::Zeroize::zeroize(&mut auth.buffer);
        self.checked("Esys_TR_SetAuth", answered)
    }

    /// The name of `object` the context holds (`Esys_TR_GetName`).
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] for a handle the context does not hold.
    pub fn tr_get_name(&self, object: &Object<'_>) -> Result<Vec<u8>, Error> {
        let mut name = ptr::null_mut();
        // SAFETY: TS-2, TS-3, TS-5: the context is live; the object its own;
        // the output's address a local.
        let answered = unsafe { ffi::Esys_TR_GetName(self.esys(), object.handle, &raw mut name) };
        self.checked("Esys_TR_GetName", answered)?;
        let name = written("Esys_TR_GetName", owned::<handles::Tpm2bName>(name))?;
        Ok(held(&name, |name| name.held().to_vec()))
    }

    /// A session of `kind` started (`TPM2_StartAuthSession`), salted by
    /// `key` and bound to `bind` where they are given, its parameter
    /// encryption AES-128 in CFB mode where `encrypted`, its digest
    /// `hash`; flushed when it is dropped.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the TPM refused it.
    pub fn start_auth_session(
        &self,
        key: Option<&Object<'_>>,
        bind: Option<&Object<'_>>,
        kind: SessionKind,
        encrypted: bool,
        hash: u16,
    ) -> Result<Object<'_>, Error> {
        let none = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        let mut symmetric: ffi::TPMT_SYM_DEF = zeroed();
        if encrypted {
            symmetric.algorithm = id(ffi::TPM2_ALG_AES);
            symmetric.keyBits.aes = 128;
            symmetric.mode.aes = id(ffi::TPM2_ALG_CFB);
        } else {
            symmetric.algorithm = id(ffi::TPM2_ALG_NULL);
        }
        let mut session = none;
        // SAFETY: TS-2, TS-3, TS-4: the context is live; the key and the
        // bound object its own; the symmetric definition borrowed; no
        // caller's nonce (the ESAPI makes one); the handle written into a
        // local.
        let answered = unsafe {
            ffi::Esys_StartAuthSession(
                self.esys(),
                key.map_or(none, |key| key.handle),
                bind.map_or(none, |bind| bind.handle),
                none,
                none,
                none,
                ptr::null(),
                session_type(kind),
                &raw const symmetric,
                hash,
                &raw mut session,
            )
        };
        self.checked("Esys_StartAuthSession", answered)?;
        Ok(self.object(session, Release::Flush))
    }

    /// The TPM's latest nonce of `session` (`Esys_TRSess_GetNonceTPM`): what
    /// a signature `TPM2_PolicySigned` checks covers, bound to this session.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] for a handle that is no session of the context's.
    pub fn trsess_get_nonce_tpm(&self, session: &Object<'_>) -> Result<Vec<u8>, Error> {
        let mut nonce = ptr::null_mut();
        let answered =
            // SAFETY: TS-2, TS-3, TS-5: the context is live; the session its own;
            // the output's address a local.
            unsafe { ffi::Esys_TRSess_GetNonceTPM(self.esys(), session.handle, &raw mut nonce) };
        self.checked("Esys_TRSess_GetNonceTPM", answered)?;
        let nonce = written(
            "Esys_TRSess_GetNonceTPM",
            owned::<handles::Tpm2bDigest>(nonce),
        )?;
        Ok(held(&nonce, |nonce| nonce.held().to_vec()))
    }

    /// The attributes of `session` in `mask` set to `attributes`
    /// (`Esys_TRSess_SetAttributes`; [`crate::session`]).
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] for a handle that is no session of the context's.
    pub fn trsess_set_attributes(
        &self,
        session: &Object<'_>,
        attributes: u8,
        mask: u8,
    ) -> Result<(), Error> {
        // SAFETY: TS-2, TS-3: the context is live; the session its own.
        let answered = unsafe {
            ffi::Esys_TRSess_SetAttributes(self.esys(), session.handle, attributes, mask)
        };
        self.checked("Esys_TRSess_SetAttributes", answered)
    }

    /// What `pcr` of the bank `hash` holds (`TPM2_PCR_Read`); none where
    /// the TPM answers no value for it -- the bank is not active.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for a PCR beyond 23; [`Error::Failed`] where the
    /// TPM refused.
    pub fn pcr_read(&self, hash: u16, pcr: u8) -> Result<Option<Vec<u8>>, Error> {
        let selection = selection(hash, &[pcr])?;
        let none = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        let mut values = ptr::null_mut();
        // SAFETY: TS-2, TS-4, TS-5: the context is live; the selection
        // borrowed; the counter and the selection answered not asked for;
        // the values' address a local.
        let answered = unsafe {
            ffi::Esys_PCR_Read(
                self.esys(),
                none,
                none,
                none,
                &raw const selection,
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut values,
            )
        };
        self.checked("Esys_PCR_Read", answered)?;
        let values = written("Esys_PCR_Read", owned::<handles::TpmlDigest>(values))?;
        Ok(held(&values, |values| {
            (values.count >= 1)
                .then(|| values.digests.first().map(|digest| digest.held().to_vec()))
                .flatten()
        }))
    }

    /// The public area of `object` as a marshalled `TPM2B_PUBLIC`, and its
    /// name (`TPM2_ReadPublic`).
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the TPM refused.
    pub fn read_public(&self, object: &Object<'_>) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let none = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        let (mut area, mut name) = (ptr::null_mut(), ptr::null_mut());
        // SAFETY: TS-2, TS-3, TS-5: the context is live; the object its own;
        // the outputs' addresses locals, the qualified name not asked for.
        let answered = unsafe {
            ffi::Esys_ReadPublic(
                self.esys(),
                object.handle,
                none,
                none,
                none,
                &raw mut area,
                &raw mut name,
                ptr::null_mut(),
            )
        };
        self.checked("Esys_ReadPublic", answered)?;
        let (area, name) = (
            owned::<handles::Tpm2bPublic>(area),
            owned::<handles::Tpm2bName>(name),
        );
        let (area, name) = (
            written("Esys_ReadPublic", area)?,
            written("Esys_ReadPublic", name)?,
        );
        Ok((
            public::marshalled(&area)?,
            held(&name, |name| name.held().to_vec()),
        ))
    }

    /// An object made under `parent` (`TPM2_Create`) from the template
    /// `template`, a marshalled `TPM2B_PUBLIC`, its sensitive data `data`
    /// where it is a sealed data object and its authorization value `auth`;
    /// the marshalled `TPM2B_PRIVATE` and `TPM2B_PUBLIC` the TPM answers.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for data or a value larger than a TPM takes;
    /// [`Error::Failed`] where the template is no `TPM2B_PUBLIC` or the
    /// TPM refused.
    pub fn create(
        &self,
        parent: &Object<'_>,
        authorizations: &[Auth<'_>],
        template: &[u8],
        data: &[u8],
        auth: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let template = public::unmarshalled(template)?;
        let mut sensitive: ffi::TPM2B_SENSITIVE_CREATE = zeroed();
        // The value first: a refused one leaves nothing of the data behind,
        // and refused data leaves the value wiped.
        sensitive.sensitive.userAuth = ffi::TPM2B_AUTH::of(auth)?;
        match ffi::TPM2B_SENSITIVE_DATA::of(data) {
            Ok(held) => sensitive.sensitive.data = held,
            Err(why) => {
                atomos_secret::Zeroize::zeroize(&mut sensitive.sensitive.userAuth.buffer);
                return Err(why);
            }
        }
        let selection: ffi::TPML_PCR_SELECTION = zeroed();
        let outside = ffi::TPM2B_DATA::empty();
        let [one, two, three] = sessions(authorizations);
        let (mut private, mut area) = (ptr::null_mut(), ptr::null_mut());
        // SAFETY: TS-2, TS-3, TS-4, TS-5: the context is live; the parent
        // its own; the inputs borrowed; the outputs' addresses locals, the
        // creation data, hash and ticket not asked for.
        let answered = unsafe {
            ffi::Esys_Create(
                self.esys(),
                parent.handle,
                one,
                two,
                three,
                &raw const sensitive,
                &raw const template,
                &raw const outside,
                &raw const selection,
                &raw mut private,
                &raw mut area,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        atomos_secret::Zeroize::zeroize(&mut sensitive.sensitive.data.buffer);
        atomos_secret::Zeroize::zeroize(&mut sensitive.sensitive.userAuth.buffer);
        self.checked("Esys_Create", answered)?;
        let private = written("Esys_Create", owned::<handles::Tpm2bPrivate>(private))?;
        let area = written("Esys_Create", owned::<handles::Tpm2bPublic>(area))?;
        Ok((public::private(&private)?, public::marshalled(&area)?))
    }

    /// A primary object made in `hierarchy` (`TPM2_CreatePrimary`) from the
    /// template `template`, a marshalled `TPM2B_PUBLIC`: the object,
    /// flushed when it is dropped, and the marshalled `TPM2B_PUBLIC` the
    /// TPM answers.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the template is no `TPM2B_PUBLIC` or the TPM
    /// refused.
    pub fn create_primary(
        &self,
        hierarchy: Entity<'_>,
        authorizations: &[Auth<'_>],
        template: &[u8],
    ) -> Result<(Object<'_>, Vec<u8>), Error> {
        let template = public::unmarshalled(template)?;
        let sensitive: ffi::TPM2B_SENSITIVE_CREATE = zeroed();
        let selection: ffi::TPML_PCR_SELECTION = zeroed();
        let outside = ffi::TPM2B_DATA::empty();
        let [one, two, three] = sessions(authorizations);
        let mut object = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        let mut area = ptr::null_mut();
        // SAFETY: TS-2, TS-3, TS-4, TS-5: as `create`; the object's handle
        // written into a local.
        let answered = unsafe {
            ffi::Esys_CreatePrimary(
                self.esys(),
                entity(hierarchy),
                one,
                two,
                three,
                &raw const sensitive,
                &raw const template,
                &raw const outside,
                &raw const selection,
                &raw mut object,
                &raw mut area,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        self.checked("Esys_CreatePrimary", answered)?;
        let object = self.object(object, Release::Flush);
        let area = written("Esys_CreatePrimary", owned::<handles::Tpm2bPublic>(area))?;
        Ok((object, public::marshalled(&area)?))
    }

    /// The object of the marshalled `TPM2B_PRIVATE` `private` and
    /// `TPM2B_PUBLIC` `area` loaded under `parent` (`TPM2_Load`), flushed
    /// when it is dropped.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the halves are no such structures or the TPM
    /// refused them.
    pub fn load(
        &self,
        parent: &Object<'_>,
        authorizations: &[Auth<'_>],
        private: &[u8],
        area: &[u8],
    ) -> Result<Object<'_>, Error> {
        let private = public::private_unmarshalled(private)?;
        let area = public::unmarshalled(area)?;
        let [one, two, three] = sessions(authorizations);
        let mut object = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        // SAFETY: TS-2, TS-3, TS-4: the context is live; the parent its own;
        // the halves borrowed; the handle written into a local.
        let answered = unsafe {
            ffi::Esys_Load(
                self.esys(),
                parent.handle,
                one,
                two,
                three,
                &raw const private,
                &raw const area,
                &raw mut object,
            )
        };
        self.checked("Esys_Load", answered)?;
        Ok(self.object(object, Release::Flush))
    }

    /// The public key of the marshalled `TPM2B_PUBLIC` `area` loaded into
    /// `hierarchy` (`TPM2_LoadExternal`), flushed when it is dropped.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the area is no such structure or the TPM
    /// refused it.
    pub fn load_external(&self, area: &[u8], hierarchy: Entity<'_>) -> Result<Object<'_>, Error> {
        let area = public::unmarshalled(area)?;
        let none = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        let mut object = none;
        // SAFETY: TS-2, TS-4: the context is live; the area borrowed, no
        // private part; the handle written into a local.
        let answered = unsafe {
            ffi::Esys_LoadExternal(
                self.esys(),
                none,
                none,
                none,
                ptr::null(),
                &raw const area,
                entity(hierarchy),
                &raw mut object,
            )
        };
        self.checked("Esys_LoadExternal", answered)?;
        Ok(self.object(object, Release::Flush))
    }

    /// The secret the sealed data object `object` holds (`TPM2_Unseal`).
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the TPM refused.
    pub fn unseal(
        &self,
        object: &Object<'_>,
        authorizations: &[Auth<'_>],
    ) -> Result<atomos_secret::Bytes, Error> {
        let [one, two, three] = sessions(authorizations);
        let mut data = ptr::null_mut();
        let answered =
            // SAFETY: TS-2, TS-3, TS-5: the context is live; the object its own;
            // the output's address a local.
            unsafe { ffi::Esys_Unseal(self.esys(), object.handle, one, two, three, &raw mut data) };
        self.checked("Esys_Unseal", answered)?;
        let data = written("Esys_Unseal", owned::<handles::Tpm2bSensitiveData>(data))?;
        Ok(held_mut(&data, wiped))
    }

    /// `signature` over `digest` checked by the TPM with `key`
    /// (`TPM2_VerifySignature`): the ticket that says it did. ECDSA's and
    /// RSASSA's signatures are checked.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for a digest or signature larger than a TPM takes;
    /// [`Error::Unknown`] for a signature of another scheme;
    /// [`Error::Failed`] where the TPM refused it -- `TPM_RC_SIGNATURE` for
    /// a signature not the key's.
    pub fn verify_signature(
        &self,
        key: &Object<'_>,
        digest: &[u8],
        signature: &Signature,
    ) -> Result<Verified, Error> {
        let digest = ffi::TPM2B_DIGEST::of(digest)?;
        let checked_signature = public::signature_of(signature)?;
        let none = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        let mut ticket = ptr::null_mut();
        // SAFETY: TS-2, TS-3, TS-4, TS-5: the context is live; the key its
        // own; the digest and the signature borrowed; the ticket's address a
        // local.
        let answered = unsafe {
            ffi::Esys_VerifySignature(
                self.esys(),
                key.handle,
                none,
                none,
                none,
                &raw const digest,
                &raw const checked_signature,
                &raw mut ticket,
            )
        };
        self.checked("Esys_VerifySignature", answered)?;
        Ok(Verified {
            ticket: written(
                "Esys_VerifySignature",
                owned::<handles::TpmtTkVerified>(ticket),
            )?,
        })
    }

    /// `digest` signed by `key` in `scheme` (`TPM2_Sign`), with the null
    /// ticket: the key signs a digest it did not make, which only an
    /// unrestricted key does.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for a digest larger than a TPM takes;
    /// [`Error::Failed`] where the TPM refused.
    pub fn sign(
        &self,
        key: &Object<'_>,
        authorizations: &[Auth<'_>],
        digest: &[u8],
        scheme: Scheme,
    ) -> Result<crate::Signature, Error> {
        let digest = ffi::TPM2B_DIGEST::of(digest)?;
        let scheme = signing_scheme(scheme);
        let mut validation: ffi::TPMT_TK_HASHCHECK = zeroed();
        validation.tag = id(ffi::TPM2_ST_HASHCHECK);
        validation.hierarchy = ffi::TPM2_RH_NULL;
        let [one, two, three] = sessions(authorizations);
        let mut signature = ptr::null_mut();
        // SAFETY: TS-2, TS-3, TS-4, TS-5: the context is live; the key its
        // own; the inputs borrowed; the signature's address a local.
        let answered = unsafe {
            ffi::Esys_Sign(
                self.esys(),
                key.handle,
                one,
                two,
                three,
                &raw const digest,
                &raw const scheme,
                &raw const validation,
                &raw mut signature,
            )
        };
        self.checked("Esys_Sign", answered)?;
        let signature = written("Esys_Sign", owned::<handles::TpmtSignature>(signature))?;
        Ok(public::signature(&signature))
    }

    /// Whether the TPM takes the parameters of the public area `area`, a
    /// marshalled `TPM2B_PUBLIC` (`TPM2_TestParms`).
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the area is no such structure, or the TPM
    /// refused them -- `TPM_RC_CURVE` and its kin for parameters it does
    /// not take.
    pub fn test_parms(&self, area: &[u8]) -> Result<(), Error> {
        let area = public::unmarshalled(area)?;
        let mut parameters: ffi::TPMT_PUBLIC_PARMS = zeroed();
        parameters.type_ = area.publicArea.type_;
        parameters.parameters = area.publicArea.parameters;
        let none = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        let answered =
            // SAFETY: TS-2, TS-4: the context is live; the parameters borrowed.
            unsafe { ffi::Esys_TestParms(self.esys(), none, none, none, &raw const parameters) };
        self.checked("Esys_TestParms", answered)
    }

    /// An NV index defined by `auth`'s hierarchy (`TPM2_NV_DefineSpace`),
    /// its public area `area` a marshalled `TPMS_NV_PUBLIC` and its
    /// authorization value `value`: its handle, closed when it is dropped.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the area is no such structure or the TPM
    /// refused.
    pub fn nv_define_space(
        &self,
        auth: Entity<'_>,
        authorizations: &[Auth<'_>],
        value: &[u8],
        area: &[u8],
    ) -> Result<Object<'_>, Error> {
        let mut value = ffi::TPM2B_AUTH::of(value)?;
        let mut sized: ffi::TPM2B_NV_PUBLIC = zeroed();
        sized.nvPublic = super::nv::unmarshalled(area)?;
        let [one, two, three] = sessions(authorizations);
        let mut index = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        // SAFETY: TS-2, TS-4: the context is live; the inputs borrowed; the
        // handle written into a local.
        let answered = unsafe {
            ffi::Esys_NV_DefineSpace(
                self.esys(),
                entity(auth),
                one,
                two,
                three,
                &raw const value,
                &raw const sized,
                &raw mut index,
            )
        };
        atomos_secret::Zeroize::zeroize(&mut value.buffer);
        self.checked("Esys_NV_DefineSpace", answered)?;
        Ok(self.object(index, Release::Close))
    }

    /// The NV index `index` taken away by `auth`'s hierarchy
    /// (`TPM2_NV_UndefineSpace`): its handle ends with it.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the TPM refused; the handle is closed then.
    pub fn nv_undefine_space(
        &self,
        auth: Entity<'_>,
        index: Object<'_>,
        authorizations: &[Auth<'_>],
    ) -> Result<(), Error> {
        let [one, two, three] = sessions(authorizations);
        // SAFETY: TS-2, TS-3: the context is live; the index its own, whose
        // handle the ESAPI releases where the command succeeds.
        let answered = unsafe {
            ffi::Esys_NV_UndefineSpace(self.esys(), entity(auth), index.handle, one, two, three)
        };
        self.checked("Esys_NV_UndefineSpace", answered)?;
        index.ended();
        Ok(())
    }

    /// The public area of the NV index `index` as a marshalled
    /// `TPMS_NV_PUBLIC`, and its name (`TPM2_NV_ReadPublic`).
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the TPM refused.
    pub fn nv_read_public(&self, index: &Object<'_>) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let none = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        let (mut area, mut name) = (ptr::null_mut(), ptr::null_mut());
        // SAFETY: TS-2, TS-3, TS-5: the context is live; the index its own;
        // the outputs' addresses locals.
        let answered = unsafe {
            ffi::Esys_NV_ReadPublic(
                self.esys(),
                index.handle,
                none,
                none,
                none,
                &raw mut area,
                &raw mut name,
            )
        };
        self.checked("Esys_NV_ReadPublic", answered)?;
        let area = written("Esys_NV_ReadPublic", owned::<handles::Tpm2bNvPublic>(area))?;
        let name = written("Esys_NV_ReadPublic", owned::<handles::Tpm2bName>(name))?;
        let area = held(&area, |area| super::nv::marshalled(&area.nvPublic))?;
        Ok((area, held(&name, |name| name.held().to_vec())))
    }

    /// `size` bytes of the NV index `index` from `offset`, read by `auth`
    /// (`TPM2_NV_Read`).
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the TPM refused.
    pub fn nv_read(
        &self,
        auth: Entity<'_>,
        index: &Object<'_>,
        authorizations: &[Auth<'_>],
        size: u16,
        offset: u16,
    ) -> Result<Vec<u8>, Error> {
        let [one, two, three] = sessions(authorizations);
        let mut data = ptr::null_mut();
        // SAFETY: TS-2, TS-3, TS-5: the context is live; the index its own;
        // the output's address a local.
        let answered = unsafe {
            ffi::Esys_NV_Read(
                self.esys(),
                entity(auth),
                index.handle,
                one,
                two,
                three,
                size,
                offset,
                &raw mut data,
            )
        };
        self.checked("Esys_NV_Read", answered)?;
        let data = written("Esys_NV_Read", owned::<handles::Tpm2bMaxNvBuffer>(data))?;
        Ok(held(&data, |data| data.held().to_vec()))
    }

    /// `data` written into the NV index `index` at `offset`, authorised by
    /// `auth` (`TPM2_NV_Write`).
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for more data than one write takes;
    /// [`Error::Failed`] where the TPM refused.
    pub fn nv_write(
        &self,
        auth: Entity<'_>,
        index: &Object<'_>,
        authorizations: &[Auth<'_>],
        data: &[u8],
        offset: u16,
    ) -> Result<(), Error> {
        let data = ffi::TPM2B_MAX_NV_BUFFER::of(data)?;
        let [one, two, three] = sessions(authorizations);
        // SAFETY: TS-2, TS-3, TS-4: the context is live; the index its own;
        // the data borrowed.
        let answered = unsafe {
            ffi::Esys_NV_Write(
                self.esys(),
                entity(auth),
                index.handle,
                one,
                two,
                three,
                &raw const data,
                offset,
            )
        };
        self.checked("Esys_NV_Write", answered)
    }

    /// The counter `index` counted once, authorised by `auth`
    /// (`TPM2_NV_Increment`): its own authorization value, or a policy
    /// session of `authorizations`.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the TPM refused.
    pub fn nv_increment(
        &self,
        auth: Entity<'_>,
        index: &Object<'_>,
        authorizations: &[Auth<'_>],
    ) -> Result<(), Error> {
        let [one, two, three] = sessions(authorizations);
        // SAFETY: TS-2, TS-3: the context is live; the index its own.
        let answered = unsafe {
            ffi::Esys_NV_Increment(self.esys(), entity(auth), index.handle, one, two, three)
        };
        self.checked("Esys_NV_Increment", answered)
    }

    /// `TPM2_PolicyPCR` in `session` over `pcrs` of the bank `hash`, its
    /// `pcrDigest` `digest`: empty for what they hold now.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for a PCR beyond 23 or a digest larger than a TPM
    /// takes; [`Error::Failed`] where the TPM refused.
    pub fn policy_pcr(
        &self,
        session: &Object<'_>,
        digest: &[u8],
        hash: u16,
        pcrs: &[u8],
    ) -> Result<(), Error> {
        let digest = ffi::TPM2B_DIGEST::of(digest)?;
        let selection = selection(hash, pcrs)?;
        let none = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        // SAFETY: TS-2, TS-3, TS-4: the context is live; the session its
        // own; the inputs borrowed.
        let answered = unsafe {
            ffi::Esys_PolicyPCR(
                self.esys(),
                session.handle,
                none,
                none,
                none,
                &raw const digest,
                &raw const selection,
            )
        };
        self.checked("Esys_PolicyPCR", answered)
    }

    /// `TPM2_PolicyAuthorize` in `session`: `approved` under `reference`,
    /// approved by the key of `name`, as `ticket` says the TPM checked --
    /// the null ticket where none is given, which only a trial session
    /// takes.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for a field larger than a TPM takes;
    /// [`Error::Failed`] where the TPM refused.
    pub fn policy_authorize(
        &self,
        session: &Object<'_>,
        approved: &[u8],
        reference: &[u8],
        name: &[u8],
        ticket: Option<&Verified>,
    ) -> Result<(), Error> {
        let approved = ffi::TPM2B_DIGEST::of(approved)?;
        let reference = ffi::TPM2B_NONCE::of(reference)?;
        let name = ffi::TPM2B_NAME::of(name)?;
        let mut null: ffi::TPMT_TK_VERIFIED = zeroed();
        null.tag = id(ffi::TPM2_ST_VERIFIED);
        null.hierarchy = ffi::TPM2_RH_NULL;
        let ticket = ticket.map_or(ptr::from_ref(&null), |ticket| {
            ticket.ticket.as_ptr().cast_const()
        });
        let none = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        // SAFETY: TS-2, TS-3, TS-4: the context is live; the session its
        // own; the inputs borrowed, the ticket the null one or one the ESAPI
        // answered and its owner holds.
        let answered = unsafe {
            ffi::Esys_PolicyAuthorize(
                self.esys(),
                session.handle,
                none,
                none,
                none,
                &raw const approved,
                &raw const reference,
                &raw const name,
                ticket,
            )
        };
        self.checked("Esys_PolicyAuthorize", answered)
    }

    /// `TPM2_PolicyAuthorizeNV` in `session`: the policy the NV index
    /// `index` holds, read by `auth`.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the TPM refused.
    pub fn policy_authorize_nv(
        &self,
        auth: Entity<'_>,
        index: &Object<'_>,
        session: &Object<'_>,
        authorizations: &[Auth<'_>],
    ) -> Result<(), Error> {
        let [one, two, three] = sessions(authorizations);
        // SAFETY: TS-2, TS-3: the context is live; the index and the session
        // its own.
        let answered = unsafe {
            ffi::Esys_PolicyAuthorizeNV(
                self.esys(),
                entity(auth),
                index.handle,
                session.handle,
                one,
                two,
                three,
            )
        };
        self.checked("Esys_PolicyAuthorizeNV", answered)
    }

    /// `TPM2_PolicyNV` in `session`: the NV index `index` from `offset`,
    /// read by `auth`, compared with `operand` by `operation` (`TPM_EO`,
    /// TPM 2.0 Part 2, section 6.8).
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for an operand larger than a TPM takes;
    /// [`Error::Failed`] where the TPM refused.
    #[expect(
        clippy::too_many_arguments,
        reason = "the command's own parameters, as TPM 2.0 Part 3 names them"
    )]
    pub fn policy_nv(
        &self,
        auth: Entity<'_>,
        index: &Object<'_>,
        session: &Object<'_>,
        authorizations: &[Auth<'_>],
        operand: &[u8],
        offset: u16,
        operation: u16,
    ) -> Result<(), Error> {
        let operand = ffi::TPM2B_OPERAND::of(operand)?;
        let [one, two, three] = sessions(authorizations);
        // SAFETY: TS-2, TS-3, TS-4: the context is live; the index and the
        // session its own; the operand borrowed.
        let answered = unsafe {
            ffi::Esys_PolicyNV(
                self.esys(),
                entity(auth),
                index.handle,
                session.handle,
                one,
                two,
                three,
                &raw const operand,
                offset,
                operation,
            )
        };
        self.checked("Esys_PolicyNV", answered)
    }

    /// `TPM2_PolicyNvWritten` in `session`: the NV index the command it is
    /// used for names written where `written`, else never written (TPM 2.0
    /// Part 3, section 23.20).
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the TPM refused.
    pub fn policy_nv_written(&self, session: &Object<'_>, written: bool) -> Result<(), Error> {
        let none = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        let written = ffi::TPMI_YES_NO::from(written);
        let answered =
            // SAFETY: TS-2, TS-3: the context is live; the session its own.
            unsafe { ffi::Esys_PolicyNvWritten(self.esys(), session.handle, none, none, none, written) };
        self.checked("Esys_PolicyNvWritten", answered)
    }

    /// `TPM2_PolicyCpHash` in `session`: the command's parameters bound to
    /// `digest`.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for a digest larger than a TPM takes;
    /// [`Error::Failed`] where the TPM refused.
    pub fn policy_cp_hash(&self, session: &Object<'_>, digest: &[u8]) -> Result<(), Error> {
        let digest = ffi::TPM2B_DIGEST::of(digest)?;
        let none = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        // SAFETY: TS-2, TS-3, TS-4: the context is live; the session its
        // own; the digest borrowed.
        let answered = unsafe {
            ffi::Esys_PolicyCpHash(
                self.esys(),
                session.handle,
                none,
                none,
                none,
                &raw const digest,
            )
        };
        self.checked("Esys_PolicyCpHash", answered)
    }

    /// `TPM2_PolicySecret` in `session`: `auth`'s authorization shown in
    /// `authorizations`, no nonce, command parameters, reference or
    /// expiration bound, no ticket asked for.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the TPM refused.
    pub fn policy_secret(
        &self,
        auth: Entity<'_>,
        session: &Object<'_>,
        authorizations: &[Auth<'_>],
    ) -> Result<(), Error> {
        let (nonce, hash, reference) = (
            ffi::TPM2B_NONCE::empty(),
            ffi::TPM2B_DIGEST::empty(),
            ffi::TPM2B_NONCE::empty(),
        );
        let [one, two, three] = sessions(authorizations);
        // SAFETY: TS-2, TS-3, TS-4, TS-5: the context is live; the session
        // its own; the inputs borrowed; the timeout and ticket not asked for.
        let answered = unsafe {
            ffi::Esys_PolicySecret(
                self.esys(),
                entity(auth),
                session.handle,
                one,
                two,
                three,
                &raw const nonce,
                &raw const hash,
                &raw const reference,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        self.checked("Esys_PolicySecret", answered)
    }

    /// `TPM2_PolicySigned` in `session`: a signature by `key` over the
    /// session's `nonceTPM` where `nonce_tpm` asks for it, `cp_hash`,
    /// `reference` and `expiration` (TPM 2.0 Part 3, section 23.3), no
    /// ticket asked for.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for a field larger than a TPM takes;
    /// [`Error::Failed`] where the TPM refused -- `TPM_RC_SIGNATURE` for a
    /// signature not the key's.
    #[expect(
        clippy::too_many_arguments,
        reason = "the command's own parameters, as TPM 2.0 Part 3 names them"
    )]
    pub fn policy_signed(
        &self,
        key: &Object<'_>,
        session: &Object<'_>,
        nonce_tpm: &[u8],
        cp_hash: &[u8],
        reference: &[u8],
        expiration: i32,
        signature: &Signature,
    ) -> Result<(), Error> {
        let (nonce_tpm, cp_hash, reference) = (
            ffi::TPM2B_NONCE::of(nonce_tpm)?,
            ffi::TPM2B_DIGEST::of(cp_hash)?,
            ffi::TPM2B_NONCE::of(reference)?,
        );
        let signature = public::signature_of(signature)?;
        let none = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        // SAFETY: TS-2, TS-3, TS-4, TS-5: the context is live; the key and the
        // session its own; the inputs borrowed; the timeout and ticket not
        // asked for.
        let answered = unsafe {
            ffi::Esys_PolicySigned(
                self.esys(),
                key.handle,
                session.handle,
                none,
                none,
                none,
                &raw const nonce_tpm,
                &raw const cp_hash,
                &raw const reference,
                expiration,
                &raw const signature,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        self.checked("Esys_PolicySigned", answered)
    }

    /// `TPM2_PolicyCommandCode` in `session`: the command `code` alone.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the TPM refused.
    pub fn policy_command_code(&self, session: &Object<'_>, code: u32) -> Result<(), Error> {
        let none = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        // SAFETY: TS-2, TS-3: the context is live; the session its own.
        let answered = unsafe {
            ffi::Esys_PolicyCommandCode(self.esys(), session.handle, none, none, none, code)
        };
        self.checked("Esys_PolicyCommandCode", answered)
    }

    /// `TPM2_PolicyAuthValue` in `session`: the object's authorization
    /// value bound into the session's HMAC.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the TPM refused.
    pub fn policy_auth_value(&self, session: &Object<'_>) -> Result<(), Error> {
        let none = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        let answered =
            // SAFETY: TS-2, TS-3: the context is live; the session its own.
            unsafe { ffi::Esys_PolicyAuthValue(self.esys(), session.handle, none, none, none) };
        self.checked("Esys_PolicyAuthValue", answered)
    }

    /// `TPM2_PolicyOR` in `session` of `branches`, two to eight digests.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for more branches or a longer digest than a TPM
    /// takes; [`Error::Failed`] where the TPM refused.
    pub fn policy_or(&self, session: &Object<'_>, branches: &[&[u8]]) -> Result<(), Error> {
        let mut list: ffi::TPML_DIGEST = zeroed();
        let most = list.digests.len();
        for (place, branch) in list.digests.iter_mut().zip(branches) {
            *place = ffi::TPM2B_DIGEST::of(branch)?;
        }
        if branches.len() > most {
            return Err(unfit("TPML_DIGEST", branches.len(), most));
        }
        list.count = u32::try_from(branches.len())
            .map_err(|_| unfit("TPML_DIGEST", branches.len(), most))?;
        let none = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        // SAFETY: TS-2, TS-3, TS-4: the context is live; the session its
        // own; the list borrowed.
        let answered = unsafe {
            ffi::Esys_PolicyOR(
                self.esys(),
                session.handle,
                none,
                none,
                none,
                &raw const list,
            )
        };
        self.checked("Esys_PolicyOR", answered)
    }

    /// The policy digest of `session` (`TPM2_PolicyGetDigest`).
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the TPM refused.
    pub fn policy_get_digest(&self, session: &Object<'_>) -> Result<Vec<u8>, Error> {
        let none = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        let mut digest = ptr::null_mut();
        // SAFETY: TS-2, TS-3, TS-5: the context is live; the session its own;
        // the output's address a local.
        let answered = unsafe {
            ffi::Esys_PolicyGetDigest(
                self.esys(),
                session.handle,
                none,
                none,
                none,
                &raw mut digest,
            )
        };
        self.checked("Esys_PolicyGetDigest", answered)?;
        let digest = written(
            "Esys_PolicyGetDigest",
            owned::<handles::Tpm2bDigest>(digest),
        )?;
        Ok(held(&digest, |digest| digest.held().to_vec()))
    }

    /// `count` values of `capability` from `property` on
    /// (`TPM2_GetCapability`), in `authorizations` -- an audit session among
    /// them --, and whether the TPM holds more.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the TPM refused.
    pub fn get_capability(
        &self,
        authorizations: &[Auth<'_>],
        capability: u32,
        property: u32,
        count: u32,
    ) -> Result<(Capability, bool), Error> {
        let [one, two, three] = sessions(authorizations);
        let mut more = 0;
        let mut data = ptr::null_mut();
        // SAFETY: TS-2, TS-5: the context is live; the outputs' addresses
        // locals.
        let answered = unsafe {
            ffi::Esys_GetCapability(
                self.esys(),
                one,
                two,
                three,
                capability,
                property,
                count,
                &raw mut more,
                &raw mut data,
            )
        };
        self.checked("Esys_GetCapability", answered)?;
        let data = written(
            "Esys_GetCapability",
            owned::<handles::TpmsCapabilityData>(data),
        )?;
        Ok((held(&data, public::capability), more != 0))
    }

    /// `auth`'s hierarchy given the authorization value `value`
    /// (`TPM2_HierarchyChangeAuth`): the owner's or the lockout's.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for a value longer than a digest; [`Error::Failed`]
    /// where the TPM refused.
    pub fn hierarchy_change_auth(
        &self,
        auth: Entity<'_>,
        authorizations: &[Auth<'_>],
        value: &[u8],
    ) -> Result<(), Error> {
        let mut value = ffi::TPM2B_AUTH::of(value)?;
        let [one, two, three] = sessions(authorizations);
        // SAFETY: TS-2, TS-4: the context is live; the value borrowed.
        let answered = unsafe {
            ffi::Esys_HierarchyChangeAuth(
                self.esys(),
                entity(auth),
                one,
                two,
                three,
                &raw const value,
            )
        };
        atomos_secret::Zeroize::zeroize(&mut value.buffer);
        self.checked("Esys_HierarchyChangeAuth", answered)
    }

    /// `count` bytes of the TPM's random number generator
    /// (`TPM2_GetRandom`), at most a digest's length of its bank.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the TPM refused.
    pub fn get_random(
        &self,
        authorizations: &[Auth<'_>],
        count: u16,
    ) -> Result<atomos_secret::Bytes, Error> {
        let [one, two, three] = sessions(authorizations);
        let mut drawn = ptr::null_mut();
        let answered =
            // SAFETY: TS-2, TS-5: the context is live; the output's address a
            // local.
            unsafe { ffi::Esys_GetRandom(self.esys(), one, two, three, count, &raw mut drawn) };
        self.checked("Esys_GetRandom", answered)?;
        let drawn = written("Esys_GetRandom", owned::<handles::Tpm2bDigest>(drawn))?;
        Ok(held_mut(&drawn, wiped))
    }

    /// The TPM started afresh (`TPM2_Startup` of `TPM_SU_CLEAR`): what a
    /// platform's firmware sends before the system runs, and so no command
    /// of atomos's -- the binding's own tests send it, to an emulator
    /// started without it, as no firmware started it.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`], among it the TPM's `TPM_RC_INITIALIZE` where it
    /// was started already.
    #[cfg(test)]
    pub(crate) fn startup(&self) -> Result<(), Error> {
        // SAFETY: TS-2: the context is live.
        let answered = unsafe { ffi::Esys_Startup(self.esys(), id(ffi::TPM2_SU_CLEAR)) };
        self.checked("Esys_Startup", answered)
    }

    /// The TPM's time and clock (`TPM2_ReadClock`).
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the TPM refused.
    pub fn read_clock(&self) -> Result<Time, Error> {
        let none = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        let mut time = ptr::null_mut();
        // SAFETY: TS-2, TS-5: the context is live; the output's address a
        // local.
        let answered = unsafe { ffi::Esys_ReadClock(self.esys(), none, none, none, &raw mut time) };
        self.checked("Esys_ReadClock", answered)?;
        let time = written("Esys_ReadClock", owned::<handles::TpmsTimeInfo>(time))?;
        Ok(held(&time, |time| Time {
            time: time.time,
            clock: time.clockInfo.clock,
            reset_count: time.clockInfo.resetCount,
            restart_count: time.clockInfo.restartCount,
            safe: time.clockInfo.safe != 0,
        }))
    }

    /// The credential `blob` (a `TPM2B_ID_OBJECT`'s contents) and `secret`
    /// (a `TPM2B_ENCRYPTED_SECRET`'s) opened for `object` by `key`
    /// (`TPM2_ActivateCredential`).
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for halves larger than a TPM takes;
    /// [`Error::Failed`] where the TPM refused -- `TPM_RC_INTEGRITY` for a
    /// credential made for another key or name.
    pub fn activate_credential(
        &self,
        object: &Object<'_>,
        key: &Object<'_>,
        authorizations: &[Auth<'_>],
        blob: &[u8],
        secret: &[u8],
    ) -> Result<atomos_secret::Bytes, Error> {
        let blob = ffi::TPM2B_ID_OBJECT::of(blob)?;
        let secret = ffi::TPM2B_ENCRYPTED_SECRET::of(secret)?;
        let [one, two, three] = sessions(authorizations);
        let mut opened = ptr::null_mut();
        // SAFETY: TS-2, TS-3, TS-4, TS-5: the context is live; the objects
        // its own; the halves borrowed; the output's address a local.
        let answered = unsafe {
            ffi::Esys_ActivateCredential(
                self.esys(),
                object.handle,
                key.handle,
                one,
                two,
                three,
                &raw const blob,
                &raw const secret,
                &raw mut opened,
            )
        };
        self.checked("Esys_ActivateCredential", answered)?;
        let opened = written(
            "Esys_ActivateCredential",
            owned::<handles::Tpm2bDigest>(opened),
        )?;
        Ok(held_mut(&opened, wiped))
    }

    /// `object` made persistent at `persistent` by `auth`'s hierarchy
    /// (`TPM2_EvictControl`): the persistent object's handle, closed when
    /// it is dropped.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the TPM refused.
    pub fn evict_control(
        &self,
        auth: Entity<'_>,
        object: &Object<'_>,
        authorizations: &[Auth<'_>],
        persistent: u32,
    ) -> Result<Object<'_>, Error> {
        let [one, two, three] = sessions(authorizations);
        let mut kept = ffi::ESYS_TR(ffi::ESYS_TR_NONE);
        // SAFETY: TS-2, TS-3: the context is live; the object its own; the
        // new handle written into a local.
        let answered = unsafe {
            ffi::Esys_EvictControl(
                self.esys(),
                entity(auth),
                object.handle,
                one,
                two,
                three,
                persistent,
                &raw mut kept,
            )
        };
        self.checked("Esys_EvictControl", answered)?;
        Ok(self.object(kept, Release::Close))
    }

    /// `object` certified by `signer` with `qualifying` (`TPM2_Certify`),
    /// in the signer's own scheme.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for qualifying data longer than a TPM takes;
    /// [`Error::Failed`] where the TPM refused.
    pub fn certify(
        &self,
        object: &Object<'_>,
        signer: &Object<'_>,
        authorizations: &[Auth<'_>],
        qualifying: &[u8],
    ) -> Result<Attested, Error> {
        let qualifying = ffi::TPM2B_DATA::of(qualifying)?;
        let scheme = signing_scheme(Scheme::NULL);
        let [one, two, three] = sessions(authorizations);
        let (mut attest, mut signature) = (ptr::null_mut(), ptr::null_mut());
        // SAFETY: TS-2, TS-3, TS-4, TS-5: the context is live; the objects
        // its own; the inputs borrowed; the outputs' addresses locals.
        let answered = unsafe {
            ffi::Esys_Certify(
                self.esys(),
                object.handle,
                signer.handle,
                one,
                two,
                three,
                &raw const qualifying,
                &raw const scheme,
                &raw mut attest,
                &raw mut signature,
            )
        };
        self.checked("Esys_Certify", answered)?;
        attested("Esys_Certify", attest, signature)
    }

    /// `pcrs` of the bank `hash` quoted by `signer` with `qualifying`
    /// (`TPM2_Quote`), in the signer's own scheme.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for a PCR beyond 23 or qualifying data longer than
    /// a TPM takes; [`Error::Failed`] where the TPM refused.
    pub fn quote(
        &self,
        signer: &Object<'_>,
        authorizations: &[Auth<'_>],
        qualifying: &[u8],
        hash: u16,
        pcrs: &[u8],
    ) -> Result<Attested, Error> {
        let qualifying = ffi::TPM2B_DATA::of(qualifying)?;
        let scheme = signing_scheme(Scheme::NULL);
        let selection = selection(hash, pcrs)?;
        let [one, two, three] = sessions(authorizations);
        let (mut attest, mut signature) = (ptr::null_mut(), ptr::null_mut());
        // SAFETY: TS-2, TS-3, TS-4, TS-5: the context is live; the signer its
        // own; the inputs borrowed; the outputs' addresses locals.
        let answered = unsafe {
            ffi::Esys_Quote(
                self.esys(),
                signer.handle,
                one,
                two,
                three,
                &raw const qualifying,
                &raw const scheme,
                &raw const selection,
                &raw mut attest,
                &raw mut signature,
            )
        };
        self.checked("Esys_Quote", answered)?;
        attested("Esys_Quote", attest, signature)
    }

    /// The audit digest of `session` signed by `signer` with `qualifying`
    /// (`TPM2_GetSessionAuditDigest`), the endorsement hierarchy its
    /// privacy administrator.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for qualifying data longer than a TPM takes;
    /// [`Error::Failed`] where the TPM refused.
    pub fn get_session_audit_digest(
        &self,
        signer: &Object<'_>,
        session: &Object<'_>,
        authorizations: &[Auth<'_>],
        qualifying: &[u8],
    ) -> Result<Attested, Error> {
        let qualifying = ffi::TPM2B_DATA::of(qualifying)?;
        let scheme = signing_scheme(Scheme::NULL);
        let [one, two, three] = sessions(authorizations);
        let (mut attest, mut signature) = (ptr::null_mut(), ptr::null_mut());
        // SAFETY: TS-2, TS-3, TS-4, TS-5: the context is live; the signer and
        // the session its own; the inputs borrowed; the outputs' addresses
        // locals.
        let answered = unsafe {
            ffi::Esys_GetSessionAuditDigest(
                self.esys(),
                ffi::ESYS_TR(ffi::ESYS_TR_RH_ENDORSEMENT),
                signer.handle,
                session.handle,
                one,
                two,
                three,
                &raw const qualifying,
                &raw const scheme,
                &raw mut attest,
                &raw mut signature,
            )
        };
        self.checked("Esys_GetSessionAuditDigest", answered)?;
        attested("Esys_GetSessionAuditDigest", attest, signature)
    }

    /// The dictionary-attack protection's count of failures reset by the
    /// lockout hierarchy (`TPM2_DictionaryAttackLockReset`).
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the TPM refused.
    pub fn dictionary_attack_lock_reset(&self, authorizations: &[Auth<'_>]) -> Result<(), Error> {
        let [one, two, three] = sessions(authorizations);
        // SAFETY: TS-2: the context is live.
        let answered = unsafe {
            ffi::Esys_DictionaryAttackLockReset(
                self.esys(),
                ffi::ESYS_TR(ffi::ESYS_TR_RH_LOCKOUT),
                one,
                two,
                three,
            )
        };
        self.checked("Esys_DictionaryAttackLockReset", answered)
    }
}

/// A signing scheme of `scheme` (`TPMT_SIG_SCHEME`): its algorithm and
/// digest, or none.
fn signing_scheme(scheme: Scheme) -> ffi::TPMT_SIG_SCHEME {
    let mut signing: ffi::TPMT_SIG_SCHEME = zeroed();
    signing.scheme = scheme.algorithm;
    signing.details.any.hashAlg = scheme.hash;
    signing
}

/// The attestation `attest` and its signature `signature` `call`
/// answered, marshalled.
fn attested(
    call: &'static str,
    attest: *mut ffi::TPM2B_ATTEST,
    signature: *mut ffi::TPMT_SIGNATURE,
) -> Result<Attested, Error> {
    let (attest, signature) = (
        owned::<handles::Tpm2bAttest>(attest),
        owned::<handles::TpmtSignature>(signature),
    );
    let (attest, signature) = (written(call, attest)?, written(call, signature)?);
    Ok(Attested {
        attested: public::attest_marshalled(&attest)?,
        signature: public::signature_marshalled(&signature)?,
    })
}

/// What `read` makes of the output `owner` holds.
fn held<O: Output, T>(owner: &O, read: impl FnOnce(&O::Target) -> T) -> T {
    // SAFETY: TS-5: the owner holds a live structure the ESAPI allocated
    // for its caller, read while the owner is borrowed.
    read(unsafe { &*owner.pointer() })
}

/// What `read` makes of the output `owner` holds, which it may change -- a
/// secret wiped after it is read.
fn held_mut<O: Output, T>(owner: &O, read: impl FnOnce(&mut O::Target) -> T) -> T {
    // SAFETY: TS-5: the owner holds a live structure the ESAPI allocated
    // for its caller and nothing else points to, changed while the owner is
    // borrowed.
    read(unsafe { &mut *owner.pointer() })
}

/// An owner of an output the ESAPI allocated.
pub(super) trait Output: Sized {
    /// The structure.
    type Target;
    /// The owner of `written`.
    ///
    /// # Safety
    ///
    /// TS-5: `written` is an output the ESAPI allocated for its caller and
    /// answered success with, owned by nothing else.
    // SAFETY: TS-5: the caller hands over an output nothing else owns.
    unsafe fn taken(written: NonNull<Self::Target>) -> Self;
    /// Its pointer, the owner's.
    fn pointer(&self) -> *mut Self::Target;
}

// Each generated owner of an output the commands take over.
impl Output for handles::Tpm2bAttest {
    type Target = ffi::TPM2B_ATTEST;

    // SAFETY: TS-5: the caller hands over an output nothing else owns.
    unsafe fn taken(written: NonNull<ffi::TPM2B_ATTEST>) -> Self {
        // SAFETY: TS-5: as the caller's contract says.
        unsafe { Self::from_owned(written) }
    }

    fn pointer(&self) -> *mut ffi::TPM2B_ATTEST {
        self.as_ptr()
    }
}

impl Output for handles::Tpm2bDigest {
    type Target = ffi::TPM2B_DIGEST;

    // SAFETY: TS-5: the caller hands over an output nothing else owns.
    unsafe fn taken(written: NonNull<ffi::TPM2B_DIGEST>) -> Self {
        // SAFETY: TS-5: as the caller's contract says.
        unsafe { Self::from_owned(written) }
    }

    fn pointer(&self) -> *mut ffi::TPM2B_DIGEST {
        self.as_ptr()
    }
}

impl Output for handles::Tpm2bMaxNvBuffer {
    type Target = ffi::TPM2B_MAX_NV_BUFFER;

    // SAFETY: TS-5: the caller hands over an output nothing else owns.
    unsafe fn taken(written: NonNull<ffi::TPM2B_MAX_NV_BUFFER>) -> Self {
        // SAFETY: TS-5: as the caller's contract says.
        unsafe { Self::from_owned(written) }
    }

    fn pointer(&self) -> *mut ffi::TPM2B_MAX_NV_BUFFER {
        self.as_ptr()
    }
}

impl Output for handles::Tpm2bName {
    type Target = ffi::TPM2B_NAME;

    // SAFETY: TS-5: the caller hands over an output nothing else owns.
    unsafe fn taken(written: NonNull<ffi::TPM2B_NAME>) -> Self {
        // SAFETY: TS-5: as the caller's contract says.
        unsafe { Self::from_owned(written) }
    }

    fn pointer(&self) -> *mut ffi::TPM2B_NAME {
        self.as_ptr()
    }
}

impl Output for handles::Tpm2bNvPublic {
    type Target = ffi::TPM2B_NV_PUBLIC;

    // SAFETY: TS-5: the caller hands over an output nothing else owns.
    unsafe fn taken(written: NonNull<ffi::TPM2B_NV_PUBLIC>) -> Self {
        // SAFETY: TS-5: as the caller's contract says.
        unsafe { Self::from_owned(written) }
    }

    fn pointer(&self) -> *mut ffi::TPM2B_NV_PUBLIC {
        self.as_ptr()
    }
}

impl Output for handles::Tpm2bPrivate {
    type Target = ffi::TPM2B_PRIVATE;

    // SAFETY: TS-5: the caller hands over an output nothing else owns.
    unsafe fn taken(written: NonNull<ffi::TPM2B_PRIVATE>) -> Self {
        // SAFETY: TS-5: as the caller's contract says.
        unsafe { Self::from_owned(written) }
    }

    fn pointer(&self) -> *mut ffi::TPM2B_PRIVATE {
        self.as_ptr()
    }
}

impl Output for handles::Tpm2bPublic {
    type Target = ffi::TPM2B_PUBLIC;

    // SAFETY: TS-5: the caller hands over an output nothing else owns.
    unsafe fn taken(written: NonNull<ffi::TPM2B_PUBLIC>) -> Self {
        // SAFETY: TS-5: as the caller's contract says.
        unsafe { Self::from_owned(written) }
    }

    fn pointer(&self) -> *mut ffi::TPM2B_PUBLIC {
        self.as_ptr()
    }
}

impl Output for handles::Tpm2bSensitiveData {
    type Target = ffi::TPM2B_SENSITIVE_DATA;

    // SAFETY: TS-5: the caller hands over an output nothing else owns.
    unsafe fn taken(written: NonNull<ffi::TPM2B_SENSITIVE_DATA>) -> Self {
        // SAFETY: TS-5: as the caller's contract says.
        unsafe { Self::from_owned(written) }
    }

    fn pointer(&self) -> *mut ffi::TPM2B_SENSITIVE_DATA {
        self.as_ptr()
    }
}

impl Output for handles::TpmlDigest {
    type Target = ffi::TPML_DIGEST;

    // SAFETY: TS-5: the caller hands over an output nothing else owns.
    unsafe fn taken(written: NonNull<ffi::TPML_DIGEST>) -> Self {
        // SAFETY: TS-5: as the caller's contract says.
        unsafe { Self::from_owned(written) }
    }

    fn pointer(&self) -> *mut ffi::TPML_DIGEST {
        self.as_ptr()
    }
}

impl Output for handles::TpmsCapabilityData {
    type Target = ffi::TPMS_CAPABILITY_DATA;

    // SAFETY: TS-5: the caller hands over an output nothing else owns.
    unsafe fn taken(written: NonNull<ffi::TPMS_CAPABILITY_DATA>) -> Self {
        // SAFETY: TS-5: as the caller's contract says.
        unsafe { Self::from_owned(written) }
    }

    fn pointer(&self) -> *mut ffi::TPMS_CAPABILITY_DATA {
        self.as_ptr()
    }
}

impl Output for handles::TpmsTimeInfo {
    type Target = ffi::TPMS_TIME_INFO;

    // SAFETY: TS-5: the caller hands over an output nothing else owns.
    unsafe fn taken(written: NonNull<ffi::TPMS_TIME_INFO>) -> Self {
        // SAFETY: TS-5: as the caller's contract says.
        unsafe { Self::from_owned(written) }
    }

    fn pointer(&self) -> *mut ffi::TPMS_TIME_INFO {
        self.as_ptr()
    }
}

impl Output for handles::TpmtSignature {
    type Target = ffi::TPMT_SIGNATURE;

    // SAFETY: TS-5: the caller hands over an output nothing else owns.
    unsafe fn taken(written: NonNull<ffi::TPMT_SIGNATURE>) -> Self {
        // SAFETY: TS-5: as the caller's contract says.
        unsafe { Self::from_owned(written) }
    }

    fn pointer(&self) -> *mut ffi::TPMT_SIGNATURE {
        self.as_ptr()
    }
}

impl Output for handles::TpmtTkVerified {
    type Target = ffi::TPMT_TK_VERIFIED;

    // SAFETY: TS-5: the caller hands over an output nothing else owns.
    unsafe fn taken(written: NonNull<ffi::TPMT_TK_VERIFIED>) -> Self {
        // SAFETY: TS-5: as the caller's contract says.
        unsafe { Self::from_owned(written) }
    }

    fn pointer(&self) -> *mut ffi::TPMT_TK_VERIFIED {
        self.as_ptr()
    }
}

#[cfg(test)]
mod tests {
    use super::selection;
    use crate::Error;

    /// Verifies: TS-4. Technique: boundary, PCRs 0, 7, 8 and 23, and 24.
    /// Oracle: TPM 2.0 Part 2, section 10.6.2 -- a PCR's bit is bit `n % 8`
    /// of byte `n / 8` of a three-byte selection.
    #[test]
    fn a_selection_sets_each_pcr_s_bit_and_refuses_one_beyond_23() {
        let list = selection(0x000b, &[0, 7, 8, 23]).expect("PCRs a TPM has");
        assert_eq!(list.count, 1);
        let bank = list.pcrSelections[0];
        assert_eq!((bank.hash, bank.sizeofSelect), (0x000b, 3));
        assert_eq!(bank.pcrSelect[..3], [0x81, 0x01, 0x80]);
        assert!(matches!(selection(0x000b, &[24]), Err(Error::Unfit { .. })));
    }
}
