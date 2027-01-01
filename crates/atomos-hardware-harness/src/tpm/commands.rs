// SPDX-License-Identifier: Apache-2.0

//! The commands, one function each, and the templates of the objects the
//! harness makes (TPM 2.0 Library Part 2 for the structures, Part 3 for the
//! commands; every field written in the order Part 2 lists it).
//!
//! The objects: an RSA signing key ([`signing_key`]) -- the key a signer
//! approves a policy with, made in the TPM as the Management Plane makes
//! its own (research ms-own-keys, section 3.3); a storage key
//! ([`storage_key`]), the parent of what is sealed; and a sealed object
//! ([`sealed_object`]), which opens to a policy session alone, as every
//! secret atomos seals to a TPM does (decision 0065).

use std::io::{Read, Write};

use atomos_cryptography::digest::{Standard, standard};
use atomos_cryptography::tpm_policy::SHA256;

use super::{Answer, Authorization, Command, Error, Reader, asked, flush, sized};

/// `TPM_RH_OWNER`, the storage hierarchy, where a public key is loaded for
/// a signature's check: a check in the null hierarchy gives a null ticket,
/// which `TPM2_PolicyAuthorize` takes from nobody (TPM 2.0 Part 3, 20.1).
pub const OWNER: u32 = 0x4000_0001;

/// `TPM_RH_NULL`, the hierarchy whose seed every TPM reset makes anew:
/// what is made in it outlives no restart.
pub const NULL_HIERARCHY: u32 = 0x4000_0007;

/// `TPM_RH_ENDORSEMENT`, the hierarchy of the keys that identify the TPM
/// for its life ([`super::identity`]).
pub const ENDORSEMENT: u32 = 0x4000_000b;

/// `TPM_ECC_NIST_P256`.
pub const NIST_P256: u16 = 0x0003;

/// `TPM_ECC_NIST_P384`.
pub const NIST_P384: u16 = 0x0004;

/// `TPM_PT_LOCKOUT_COUNTER`: the dictionary-attack counter's count.
pub const LOCKOUT_COUNTER: u32 = 0x0000_020e;

/// `TPM_ALG_RSA`.
const RSA: u16 = 0x0001;
/// `TPM_ALG_KEYEDHASH`, a sealed object's type.
const KEYEDHASH: u16 = 0x0008;
/// `TPM_ALG_ECC`.
const ECC: u16 = 0x0023;
/// `TPM_ALG_NULL`.
const NULL: u16 = 0x0010;
/// `TPM_ALG_RSASSA`: PKCS #1 v1.5, the one scheme systemd 257 hands
/// `PolicyAuthorize` (decision 0065, Q-202).
const RSASSA: u16 = 0x0014;
/// `TPM_ALG_ECDSA`.
const ECDSA: u16 = 0x0018;
/// `TPM_ALG_AES`.
const AES: u16 = 0x0006;
/// `TPM_ALG_CFB`.
const CFB: u16 = 0x0043;

/// `fixedTPM`.
const FIXED_TPM: u32 = 1 << 1;
/// `fixedParent`.
const FIXED_PARENT: u32 = 1 << 4;
/// `sensitiveDataOrigin`: the TPM makes the key.
const SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
/// `userWithAuth`: the user's role by the (empty) password.
const USER_WITH_AUTH: u32 = 1 << 6;
/// `adminWithPolicy`.
const ADMIN_WITH_POLICY: u32 = 1 << 7;
/// `noDA`: no failure counts towards the lockout.
const NO_DA: u32 = 1 << 10;
/// `restricted`.
const RESTRICTED: u32 = 1 << 16;
/// `decrypt`.
const DECRYPT: u32 = 1 << 17;
/// `sign`.
const SIGN: u32 = 1 << 18;

/// `TPM_ST_HASHCHECK`, the tag of the ticket an unrestricted key signs
/// without.
const HASHCHECK: u16 = 0x8024;

/// `TPM_SE_POLICY`.
const POLICY_SESSION: u8 = 0x01;

/// `TPM_CAP_TPM_PROPERTIES`.
pub const PROPERTIES: u32 = 6;

/// An RSA key's parameters, `TPMS_RSA_PARMS`: no symmetric algorithm,
/// RSASSA over SHA-256, `bits`, the default exponent.
#[must_use]
pub fn rsa_parameters(bits: u16) -> Vec<u8> {
    let mut parameters = Vec::new();
    parameters.extend(NULL.to_be_bytes());
    parameters.extend(RSASSA.to_be_bytes());
    parameters.extend(SHA256.to_be_bytes());
    parameters.extend(bits.to_be_bytes());
    parameters.extend(0_u32.to_be_bytes());
    parameters
}

/// An ECC signing key's parameters, `TPMS_ECC_PARMS`: no symmetric
/// algorithm, ECDSA over SHA-256, `curve`, no key derivation.
#[must_use]
pub fn ecc_parameters(curve: u16) -> Vec<u8> {
    let mut parameters = Vec::new();
    parameters.extend(NULL.to_be_bytes());
    parameters.extend(ECDSA.to_be_bytes());
    parameters.extend(SHA256.to_be_bytes());
    parameters.extend(curve.to_be_bytes());
    parameters.extend(NULL.to_be_bytes());
    parameters
}

/// `TPMT_PUBLIC_PARMS` of an RSA signing key of `bits`, as
/// `TPM2_TestParms` asks it.
#[must_use]
pub fn rsa_asked(bits: u16) -> Vec<u8> {
    let mut asked = RSA.to_be_bytes().to_vec();
    asked.extend(rsa_parameters(bits));
    asked
}

/// `TPMT_PUBLIC_PARMS` of an ECC signing key on `curve`.
#[must_use]
pub fn ecc_asked(curve: u16) -> Vec<u8> {
    let mut asked = ECC.to_be_bytes().to_vec();
    asked.extend(ecc_parameters(curve));
    asked
}

/// A `TPMT_PUBLIC` of `kind`, named by SHA-256, with `attributes`, the
/// policy `policy`, its parameters and its unique part.
fn public(kind: u16, attributes: u32, policy: &[u8], parameters: &[u8], unique: &[u8]) -> Vec<u8> {
    let mut public = kind.to_be_bytes().to_vec();
    public.extend(SHA256.to_be_bytes());
    public.extend(attributes.to_be_bytes());
    public.extend(sized(policy));
    public.extend(parameters);
    public.extend(unique);
    public
}

/// An RSA signing key of `bits` the TPM makes, used by the empty password
/// and counting no failure: `unique` tells keys of one hierarchy apart,
/// since a primary key is derived from the hierarchy's seed and its
/// template alone.
#[must_use]
pub fn signing_key(bits: u16, unique: &[u8]) -> Vec<u8> {
    public(
        RSA,
        FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | USER_WITH_AUTH | NO_DA | SIGN,
        &[],
        &rsa_parameters(bits),
        &sized(unique),
    )
}

/// A storage key on NIST P-256 with AES-128 in CFB, the parent of a sealed
/// object: P-256 every PC's TPM has (the TCG PC Client Platform TPM
/// Profile), and an ECC key the TPM makes in a fraction of an RSA key's
/// time.
#[must_use]
pub fn storage_key() -> Vec<u8> {
    let mut parameters = Vec::new();
    parameters.extend(AES.to_be_bytes());
    parameters.extend(128_u16.to_be_bytes());
    parameters.extend(CFB.to_be_bytes());
    parameters.extend(NULL.to_be_bytes());
    parameters.extend(NIST_P256.to_be_bytes());
    parameters.extend(NULL.to_be_bytes());
    public(
        ECC,
        FIXED_TPM
            | FIXED_PARENT
            | SENSITIVE_DATA_ORIGIN
            | USER_WITH_AUTH
            | NO_DA
            | RESTRICTED
            | DECRYPT,
        &[],
        &parameters,
        &[0, 0, 0, 0],
    )
}

/// A sealed object that opens to a policy session whose digest is `policy`
/// alone -- no password opens it (`userWithAuth` clear) -- and counts no
/// failure.
#[must_use]
pub fn sealed_object(policy: &[u8; 32]) -> Vec<u8> {
    public(
        KEYEDHASH,
        FIXED_TPM | FIXED_PARENT | ADMIN_WITH_POLICY | NO_DA,
        policy,
        &NULL.to_be_bytes(),
        &[0, 0],
    )
}

/// The Name of the object whose `TPMT_PUBLIC` is `public`: its name
/// algorithm, SHA-256, and the SHA-256 of the area (TPM 2.0 Part 1, 16).
#[must_use]
pub fn name(public: &[u8]) -> Vec<u8> {
    let mut name = SHA256.to_be_bytes().to_vec();
    name.extend(standard(Standard::TpmName, public));
    name
}

/// An object loaded in the TPM: its handle, its `TPMT_PUBLIC` and the Name
/// the TPM gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    /// Its transient handle.
    pub handle: u32,
    /// Its public area.
    pub public: Vec<u8>,
    /// Its Name, as the TPM answered it.
    pub name: Vec<u8>,
}

/// An object made under a parent and not yet loaded: what `TPM2_Create`
/// answered. Its `Debug` leaves the private area out: the sealed data,
/// wrapped.
#[derive(Clone, PartialEq, Eq)]
pub struct Created {
    /// Its private area wrapped by the parent, a `TPM2B_PRIVATE` with its
    /// size.
    pub private: Vec<u8>,
    /// Its public area.
    pub public: Vec<u8>,
}

impl std::fmt::Debug for Created {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Created")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// `parameters` asked of `device` by `TPM2_TestParms`: whether the TPM
/// supports them.
///
/// # Errors
///
/// [`Error::Refused`] where it does not; as [`asked`] else.
pub fn test_parameters(
    device: &mut (impl Read + Write + ?Sized),
    parameters: &[u8],
) -> Result<(), Error> {
    asked(
        device,
        &Command {
            code: 0x0000_018a,
            name: "TPM2_TestParms",
            handles: Vec::new(),
            authorization: None,
            parameters: parameters.to_vec(),
        },
        0,
    )
    .map(|_| ())
}

/// The creation's data, hash and ticket of `TPM2_Create` and
/// `TPM2_CreatePrimary`, read past.
fn past_creation(reader: &mut Reader<'_>) -> Result<(), Error> {
    reader.sized("creation data")?;
    reader.sized("creation hash")?;
    reader.take(6, "creation ticket")?;
    reader.sized("creation ticket")?;
    Ok(())
}

/// A primary key of `template` made in `hierarchy`, by its empty
/// password; flushed again where its answer does not read.
///
/// # Errors
///
/// As [`asked`], and [`Error::Short`] where the answer ends early.
pub fn create_primary(
    device: &mut (impl Read + Write + ?Sized),
    hierarchy: u32,
    template: &[u8],
) -> Result<Object, Error> {
    let mut parameters = vec![0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
    parameters.extend(sized(template));
    parameters.extend([0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    let Answer {
        handles,
        parameters,
    } = asked(
        device,
        &Command {
            code: 0x0000_0131,
            name: "TPM2_CreatePrimary",
            handles: vec![hierarchy],
            authorization: Some(Authorization::Password),
            parameters,
        },
        1,
    )?;
    let handle = handles[0];
    let read = || {
        let mut reader = Reader { bytes: &parameters };
        let public = reader.sized("public area")?.to_vec();
        past_creation(&mut reader)?;
        let name = reader.sized("name")?.to_vec();
        Ok(Object {
            handle,
            public,
            name,
        })
    };
    flushed_unless_read(device, handle, read())
}

/// `read`, what was read of an answer that made the object `handle`; the
/// object flushed where the answer does not read, so that nothing the
/// harness made outlives an answer it could not read.
///
/// # Errors
///
/// What `read` failed with, or [`flushed`]'s error where the object could
/// not be flushed after it.
fn flushed_unless_read<T>(
    device: &mut (impl Read + Write + ?Sized),
    handle: u32,
    read: Result<T, Error>,
) -> Result<T, Error> {
    if read.is_err() {
        flushed(device, handle)?;
    }
    read
}

/// An object of `template` holding `data` made under `parent`.
///
/// # Errors
///
/// As [`create_primary`].
pub fn create(
    device: &mut (impl Read + Write + ?Sized),
    parent: u32,
    template: &[u8],
    data: &[u8],
) -> Result<Created, Error> {
    let mut sensitive = vec![0x00, 0x00];
    sensitive.extend(sized(data));
    let mut parameters = sized(&sensitive);
    parameters.extend(sized(template));
    parameters.extend([0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    let Answer { parameters, .. } = asked(
        device,
        &Command {
            code: 0x0000_0153,
            name: "TPM2_Create",
            handles: vec![parent],
            authorization: Some(Authorization::Password),
            parameters,
        },
        0,
    )?;
    let mut reader = Reader { bytes: &parameters };
    let private = sized(reader.sized("private area")?);
    let public = reader.sized("public area")?.to_vec();
    Ok(Created { private, public })
}

/// `created` loaded under `parent`; flushed again where the answer does
/// not read.
///
/// # Errors
///
/// As [`create_primary`].
pub fn load(
    device: &mut (impl Read + Write + ?Sized),
    parent: u32,
    created: &Created,
) -> Result<Object, Error> {
    let mut parameters = created.private.clone();
    parameters.extend(sized(&created.public));
    let Answer {
        handles,
        parameters,
    } = asked(
        device,
        &Command {
            code: 0x0000_0157,
            name: "TPM2_Load",
            handles: vec![parent],
            authorization: Some(Authorization::Password),
            parameters,
        },
        1,
    )?;
    let handle = handles[0];
    let name = Reader { bytes: &parameters }
        .sized("name")
        .map(<[u8]>::to_vec);
    flushed_unless_read(device, handle, name).map(|name| Object {
        handle,
        public: created.public.clone(),
        name,
    })
}

/// The public area `public` loaded alone into `hierarchy`, for a
/// signature's check; flushed again where the answer does not read.
///
/// # Errors
///
/// As [`create_primary`].
pub fn load_external(
    device: &mut (impl Read + Write + ?Sized),
    public: &[u8],
    hierarchy: u32,
) -> Result<Object, Error> {
    let mut parameters = vec![0x00, 0x00];
    parameters.extend(sized(public));
    parameters.extend(hierarchy.to_be_bytes());
    let Answer {
        handles,
        parameters,
    } = asked(
        device,
        &Command {
            code: 0x0000_0167,
            name: "TPM2_LoadExternal",
            handles: Vec::new(),
            authorization: None,
            parameters,
        },
        1,
    )?;
    let handle = handles[0];
    let name = Reader { bytes: &parameters }
        .sized("name")
        .map(<[u8]>::to_vec);
    flushed_unless_read(device, handle, name).map(|name| Object {
        handle,
        public: public.to_vec(),
        name,
    })
}

/// `digest` signed by the key at `key` with its own scheme: its
/// `TPMT_SIGNATURE`.
///
/// # Errors
///
/// As [`asked`].
pub fn sign(
    device: &mut (impl Read + Write + ?Sized),
    key: u32,
    digest: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    let mut parameters = sized(digest);
    parameters.extend(NULL.to_be_bytes());
    parameters.extend(HASHCHECK.to_be_bytes());
    parameters.extend(NULL_HIERARCHY.to_be_bytes());
    parameters.extend([0x00, 0x00]);
    asked(
        device,
        &Command {
            code: 0x0000_015d,
            name: "TPM2_Sign",
            handles: vec![key],
            authorization: Some(Authorization::Password),
            parameters,
        },
        0,
    )
    .map(|answer| answer.parameters)
}

/// `signature` over `digest` checked by the key at `key`: the TPM's ticket
/// that it holds, `TPMT_TK_VERIFIED`.
///
/// # Errors
///
/// [`Error::Refused`] where the signature does not hold; as [`asked`]
/// else.
pub fn verify_signature(
    device: &mut (impl Read + Write + ?Sized),
    key: u32,
    digest: &[u8; 32],
    signature: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut parameters = sized(digest);
    parameters.extend(signature);
    asked(
        device,
        &Command {
            code: 0x0000_0177,
            name: "TPM2_VerifySignature",
            handles: vec![key],
            authorization: None,
            parameters,
        },
        0,
    )
    .map(|answer| answer.parameters)
}

/// A policy session started, unbound and unsalted, its digest SHA-256:
/// its handle.
///
/// # Errors
///
/// As [`asked`].
pub fn policy_session(
    device: &mut (impl Read + Write + ?Sized),
    nonce: &[u8],
) -> Result<u32, Error> {
    let mut parameters = sized(nonce);
    parameters.extend([0x00, 0x00, POLICY_SESSION]);
    parameters.extend(NULL.to_be_bytes());
    parameters.extend(SHA256.to_be_bytes());
    asked(
        device,
        &Command {
            code: 0x0000_0176,
            name: "TPM2_StartAuthSession",
            handles: vec![NULL_HIERARCHY, NULL_HIERARCHY],
            authorization: None,
            parameters,
        },
        1,
    )
    .map(|answer| answer.handles[0])
}

/// `TPM2_PolicyPCR` of the PCRs `selection` names, a `TPML_PCR_SELECTION`,
/// as they are now: the TPM takes their values itself.
///
/// # Errors
///
/// As [`asked`].
pub fn policy_pcr(
    device: &mut (impl Read + Write + ?Sized),
    session: u32,
    selection: &[u8],
) -> Result<(), Error> {
    let mut parameters = vec![0x00, 0x00];
    parameters.extend(selection);
    asked(
        device,
        &Command {
            code: 0x0000_017f,
            name: "TPM2_PolicyPCR",
            handles: vec![session],
            authorization: None,
            parameters,
        },
        0,
    )
    .map(|_| ())
}

/// `TPM2_PolicyAuthorize`: the session's digest replaced by the
/// authorization of the key named `name` under `reference`, where the
/// session's digest is `approved` and `ticket` is the TPM's of that key's
/// signature over them.
///
/// # Errors
///
/// [`Error::Refused`] where the session's digest is not `approved` or the
/// ticket is not of that approval; as [`asked`] else.
pub fn policy_authorise(
    device: &mut (impl Read + Write + ?Sized),
    session: u32,
    approved: &[u8; 32],
    reference: &[u8],
    name: &[u8],
    ticket: &[u8],
) -> Result<(), Error> {
    let mut parameters = sized(approved);
    parameters.extend(sized(reference));
    parameters.extend(sized(name));
    parameters.extend(ticket);
    asked(
        device,
        &Command {
            code: 0x0000_016a,
            name: "TPM2_PolicyAuthorize",
            handles: vec![session],
            authorization: None,
            parameters,
        },
        0,
    )
    .map(|_| ())
}

/// The session's policy digest, as the TPM holds it.
///
/// # Errors
///
/// As [`create_primary`].
pub fn policy_digest(
    device: &mut (impl Read + Write + ?Sized),
    session: u32,
) -> Result<Vec<u8>, Error> {
    let Answer { parameters, .. } = asked(
        device,
        &Command {
            code: 0x0000_0189,
            name: "TPM2_PolicyGetDigest",
            handles: vec![session],
            authorization: None,
            parameters: Vec::new(),
        },
        0,
    )?;
    Ok(Reader { bytes: &parameters }
        .sized("policy digest")?
        .to_vec())
}

/// What the sealed object at `item` holds, opened by the policy session
/// `session`.
///
/// # Errors
///
/// [`Error::Refused`] where the session's policy is not the object's; as
/// [`create_primary`] else.
pub fn unseal(
    device: &mut (impl Read + Write + ?Sized),
    item: u32,
    session: u32,
) -> Result<Vec<u8>, Error> {
    let Answer { parameters, .. } = asked(
        device,
        &Command {
            code: 0x0000_015e,
            name: "TPM2_Unseal",
            handles: vec![item],
            authorization: Some(Authorization::Policy(session)),
            parameters: Vec::new(),
        },
        0,
    )?;
    Ok(Reader { bytes: &parameters }.sized("data")?.to_vec())
}

/// The object or session at `handle` flushed from the TPM.
///
/// # Errors
///
/// As [`asked`].
pub fn flushed(device: &mut (impl Read + Write + ?Sized), handle: u32) -> Result<(), Error> {
    let response = super::exchanged(device, &flush(handle))?;
    super::answered(&response, "TPM2_FlushContext", 0).map(|_| ())
}

/// What `TPM2_GetCapability` answered of the TPM's properties
/// (`TPMS_CAPABILITY_DATA` of `TPM_CAP_TPM_PROPERTIES` after `moreData`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// Whether the TPM has more properties after those it gave.
    pub more: bool,
    /// Each property it gave, its tag and its value, in its order.
    pub values: Vec<(u32, u32)>,
}

/// At most `count` of the TPM's properties (`TPM_CAP_TPM_PROPERTIES`),
/// from `first` on.
///
/// # Errors
///
/// [`Error::Short`] where the answer ends before the properties it says it
/// gives; as [`create_primary`] else.
pub fn properties(
    device: &mut (impl Read + Write + ?Sized),
    first: u32,
    count: u32,
) -> Result<Listed, Error> {
    let mut parameters = PROPERTIES.to_be_bytes().to_vec();
    parameters.extend(first.to_be_bytes());
    parameters.extend(count.to_be_bytes());
    let Answer { parameters, .. } = asked(
        device,
        &Command {
            code: 0x0000_017a,
            name: "TPM2_GetCapability",
            handles: Vec::new(),
            authorization: None,
            parameters,
        },
        0,
    )?;
    let mut reader = Reader { bytes: &parameters };
    let more = reader.u8("more data")? != 0;
    reader.u32("capability")?;
    let given = reader.u32("property count")?;
    // Nothing is set aside for the count: each property is read from the
    // answer, and a count larger than it holds ends where it does.
    let mut values = Vec::new();
    for _ in 0..given {
        let tag = reader.u32("property")?;
        values.push((tag, reader.u32("property's value")?));
    }
    Ok(Listed { more, values })
}

/// The TPM's value of `property`, one of its properties
/// (`TPM_CAP_TPM_PROPERTIES`), such as [`LOCKOUT_COUNTER`].
///
/// # Errors
///
/// [`Error::Short`] where the answer is not of the property; as
/// [`properties`] else.
pub fn property(device: &mut (impl Read + Write + ?Sized), property: u32) -> Result<u32, Error> {
    match properties(device, property, 1)?.values.first() {
        Some(&(tag, value)) if tag == property => Ok(value),
        _ => Err(Error::Short("property asked")),
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::digest::{Standard, standard};
    use atomos_cryptography::tpm_policy::Pcr;

    use super::{
        Created, LOCKOUT_COUNTER, NULL_HIERARCHY, OWNER, create, create_primary, ecc_asked,
        flushed, load, load_external, name, policy_authorise, policy_digest, policy_pcr,
        policy_session, property, rsa_asked, sealed_object, sign, signing_key, storage_key,
        test_parameters, unseal, verify_signature,
    };
    use crate::tpm::Error;
    use crate::tpm::tests::simulated::{self, Simulated};

    #[test]
    fn the_templates_are_laid_out_as_part_2_lists_their_fields() {
        // Oracle: TPM 2.0 Part 2, 12.2.4 (TPMT_PUBLIC), 12.2.3.5
        // (TPMS_RSA_PARMS), 12.2.3.6 (TPMS_ECC_PARMS), 12.2.3.2
        // (TPMS_KEYEDHASH_PARMS), and the attribute bits of 8.3.
        let key = signing_key(2048, b"k");
        assert_eq!(
            key,
            [
                0x00, 0x01, 0x00, 0x0b, 0x00, 0x04, 0x04, 0x72, 0x00, 0x00, 0x00, 0x10, 0x00, 0x14,
                0x00, 0x0b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, b'k'
            ]
        );
        let storage = storage_key();
        assert_eq!(
            &storage[..10],
            [0x00, 0x23, 0x00, 0x0b, 0x00, 0x03, 0x04, 0x72, 0x00, 0x00]
        );
        assert_eq!(
            &storage[10..],
            [
                0x00, 0x06, 0x00, 0x80, 0x00, 0x43, 0x00, 0x10, 0x00, 0x03, 0x00, 0x10, 0x00, 0x00,
                0x00, 0x00
            ]
        );
        let sealed = sealed_object(&[0x77; 32]);
        assert_eq!(
            &sealed[..10],
            [0x00, 0x08, 0x00, 0x0b, 0x00, 0x00, 0x04, 0x92, 0x00, 0x20]
        );
        assert_eq!(&sealed[10..42], [0x77; 32]);
        assert_eq!(&sealed[42..], [0x00, 0x10, 0x00, 0x00]);
        assert_eq!(&rsa_asked(4096)[..2], [0x00, 0x01]);
        assert_eq!(&rsa_asked(4096)[8..10], [0x10, 0x00]);
        assert_eq!(
            ecc_asked(super::NIST_P384),
            [
                0x00, 0x23, 0x00, 0x10, 0x00, 0x18, 0x00, 0x0b, 0x00, 0x04, 0x00, 0x10
            ]
        );
        // A Name is the name algorithm and the area's SHA-256 (Part 1, 16).
        let named = name(&key);
        assert_eq!(&named[..2], [0x00, 0x0b]);
        assert_eq!(&named[2..], standard(Standard::TpmName, &key));
    }

    #[test]
    fn a_seal_made_loaded_and_opened_by_its_policy_takes_every_command_once() {
        // State transition through every command the claims ask, against
        // the simulated TPM: keys made and named, a signature made and
        // checked, a seal made under a parent, loaded, and opened by a
        // policy session whose digest is the seal's; everything flushed.
        let mut tpm = Simulated::new(&[(7, [7; 32]), (11, [11; 32])]);
        test_parameters(&mut tpm, &rsa_asked(2048)).expect("RSA-2048 taken");
        assert!(matches!(
            test_parameters(&mut tpm, &rsa_asked(4096)),
            Err(Error::Refused {
                command: "TPM2_TestParms",
                code: simulated::KEY_SIZE
            })
        ));
        let key =
            create_primary(&mut tpm, NULL_HIERARCHY, &signing_key(2048, b"k")).expect("a key");
        assert_eq!(key.name, name(&key.public));
        let digest = [0x42; 32];
        let signature = sign(&mut tpm, key.handle, &digest).expect("signed");
        flushed(&mut tpm, key.handle).expect("flushed");
        let checker = load_external(&mut tpm, &key.public, OWNER).expect("loaded");
        assert_eq!(checker.name, key.name);
        let ticket = verify_signature(&mut tpm, checker.handle, &digest, &signature).expect("held");
        assert!(matches!(
            verify_signature(&mut tpm, checker.handle, &[0x43; 32], &signature),
            Err(Error::Refused {
                command: "TPM2_VerifySignature",
                code: simulated::SIGNATURE
            })
        ));
        flushed(&mut tpm, checker.handle).expect("flushed");
        let (seven, eleven) = (Pcr::SECURE_BOOT, Pcr::KERNEL_BOOT);
        let selection = atomos_cryptography::tpm_policy::selection([seven, eleven]);
        let pcrs = atomos_cryptography::tpm_policy::pcr(
            &[0; 32],
            &std::collections::BTreeMap::from([(seven, [7; 32]), (eleven, [11; 32])]),
        );
        let authorised = atomos_cryptography::tpm_policy::authorise(&key.name, b"");
        let parent = create_primary(&mut tpm, NULL_HIERARCHY, &storage_key()).expect("a parent");
        let created: Created = create(
            &mut tpm,
            parent.handle,
            &sealed_object(&authorised),
            b"sealed",
        )
        .expect("made");
        let item = load(&mut tpm, parent.handle, &created).expect("loaded");
        assert_eq!(item.name, name(&created.public));
        flushed(&mut tpm, parent.handle).expect("flushed");
        let session = policy_session(&mut tpm, &[0x01; 32]).expect("a session");
        policy_pcr(&mut tpm, session, &selection).expect("bound");
        assert_eq!(policy_digest(&mut tpm, session).expect("a digest"), pcrs);
        // The ticket is of `digest`, not of the approval of `pcrs`: refused.
        assert!(matches!(
            policy_authorise(&mut tpm, session, &pcrs, b"", &key.name, &ticket),
            Err(Error::Refused {
                command: "TPM2_PolicyAuthorize",
                ..
            })
        ));
        let checker = load_external(&mut tpm, &key.public, OWNER).expect("loaded");
        let approval = atomos_cryptography::tpm_policy::approval(&pcrs, b"");
        let signer =
            create_primary(&mut tpm, NULL_HIERARCHY, &signing_key(2048, b"k")).expect("a key");
        let signature = sign(&mut tpm, signer.handle, &approval).expect("signed");
        flushed(&mut tpm, signer.handle).expect("flushed");
        let ticket =
            verify_signature(&mut tpm, checker.handle, &approval, &signature).expect("held");
        flushed(&mut tpm, checker.handle).expect("flushed");
        policy_authorise(&mut tpm, session, &pcrs, b"", &key.name, &ticket).expect("authorised");
        assert_eq!(
            policy_digest(&mut tpm, session).expect("a digest"),
            authorised
        );
        assert_eq!(
            unseal(&mut tpm, item.handle, session).expect("opened"),
            b"sealed"
        );
        assert_eq!(property(&mut tpm, LOCKOUT_COUNTER).expect("a count"), 0);
        flushed(&mut tpm, session).expect("flushed");
        flushed(&mut tpm, item.handle).expect("flushed");
        assert_eq!(tpm.loaded(), 0);
    }

    #[test]
    fn a_session_without_the_seal_s_policy_opens_nothing_and_a_property_is_the_one_asked() {
        // Partition of Unseal's answers: the session's digest not the
        // seal's is refused; and GetCapability's answer of another property
        // is refused as short of the one asked.
        let mut tpm = Simulated::new(&[]);
        let parent = create_primary(&mut tpm, NULL_HIERARCHY, &storage_key()).expect("a parent");
        let created =
            create(&mut tpm, parent.handle, &sealed_object(&[0x55; 32]), b"x").expect("made");
        let item = load(&mut tpm, parent.handle, &created).expect("loaded");
        let session = policy_session(&mut tpm, &[0x01; 32]).expect("a session");
        assert!(matches!(
            unseal(&mut tpm, item.handle, session),
            Err(Error::Refused {
                command: "TPM2_Unseal",
                code: simulated::POLICY_FAIL
            })
        ));
        assert!(matches!(
            flushed(&mut tpm, 0x8000_7777),
            Err(Error::Refused {
                command: "TPM2_FlushContext",
                ..
            })
        ));
        let mut asked_otherwise = AnsweringAnother(Simulated::new(&[]));
        assert!(matches!(
            property(&mut asked_otherwise, LOCKOUT_COUNTER),
            Err(Error::Short("property asked"))
        ));
    }

    /// A TPM that answers `TPM2_GetCapability` with the property after the
    /// one asked, as a TPM does where the one asked is not there.
    struct AnsweringAnother(Simulated);

    impl std::io::Write for AnsweringAnother {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let mut asked = bytes.to_vec();
            if asked.len() >= 18 {
                asked[17] += 1;
            }
            self.0.write(&asked)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl std::io::Read for AnsweringAnother {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(into)
        }
    }

    #[test]
    fn an_answer_that_ends_early_is_said_by_what_it_lacks() {
        // Boundary: a success that carries no parameters, for every command
        // that reads some.
        let mut empty = Empty;
        assert!(matches!(
            create_primary(&mut empty, NULL_HIERARCHY, &storage_key()),
            Err(Error::Short(_))
        ));
        assert!(matches!(
            create(&mut empty, 0x8000_0001, &storage_key(), b""),
            Err(Error::Short(_))
        ));
        let created = Created {
            private: vec![0, 0],
            public: Vec::new(),
        };
        assert!(matches!(
            load(&mut empty, 0x8000_0001, &created),
            Err(Error::Short(_))
        ));
        assert!(matches!(
            load_external(&mut empty, &[], OWNER),
            Err(Error::Short(_))
        ));
        assert!(matches!(
            policy_session(&mut empty, &[0; 16]),
            Err(Error::Short(_))
        ));
        assert!(matches!(
            policy_digest(&mut empty, 0x0300_0001),
            Err(Error::Short(_))
        ));
        assert!(matches!(
            unseal(&mut empty, 0x8000_0001, 0x0300_0001),
            Err(Error::Short(_))
        ));
        assert!(matches!(
            property(&mut empty, LOCKOUT_COUNTER),
            Err(Error::Short(_))
        ));
    }

    /// A TPM that answers every command with success and nothing else: no
    /// handle, no parameter.
    struct Empty;

    impl std::io::Write for Empty {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl std::io::Read for Empty {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            let success = [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0];
            into[..10].copy_from_slice(&success);
            Ok(10)
        }
    }

    #[test]
    fn a_created_object_s_debug_leaves_its_private_area_out() {
        // The private area wrapped by the parent holds the sealed data.
        let created = super::Created {
            private: b"sealed".to_vec(),
            public: vec![1, 2],
        };
        assert_eq!(format!("{created:?}"), "Created { public: [1, 2], .. }");
    }

    #[test]
    fn an_object_whose_answer_does_not_read_is_flushed_again() {
        // Fault injection: the TPM made the object and its answer ends
        // inside the parameters -- after the public area, before the
        // creation data; before the Name of what was loaded. The object
        // is flushed all the same, and the reading's error said; where
        // the flush is refused too, that is said, as the object stays.
        use crate::tpm::identity::tests::{Scripted, response};
        let public = storage_key();
        let mut parameters = (u16::try_from(public.len()).expect("small"))
            .to_be_bytes()
            .to_vec();
        parameters.extend(&public);
        let mut answer = vec![0x80, 0x02];
        answer.extend(
            u32::try_from(18 + parameters.len())
                .expect("small")
                .to_be_bytes(),
        );
        answer.extend(0_u32.to_be_bytes());
        answer.extend(0x8000_0007_u32.to_be_bytes());
        answer.extend(
            u32::try_from(parameters.len())
                .expect("small")
                .to_be_bytes(),
        );
        answer.extend(&parameters);
        let mut tpm = Scripted {
            responses: vec![answer.clone(), response(0, &[])],
            written: Vec::new(),
        };
        assert!(matches!(
            create_primary(&mut tpm, NULL_HIERARCHY, &public),
            Err(Error::Short("creation data"))
        ));
        assert_eq!(tpm.written[1], crate::tpm::flush(0x8000_0007));
        let mut tpm = Scripted {
            responses: vec![answer, response(0x101, &[])],
            written: Vec::new(),
        };
        assert!(matches!(
            create_primary(&mut tpm, NULL_HIERARCHY, &public),
            Err(Error::Refused {
                command: "TPM2_FlushContext",
                code: 0x101
            })
        ));
        // A load answered with a handle and no Name: the handle flushed.
        let mut loaded = vec![0x80, 0x02, 0, 0, 0, 18, 0, 0, 0, 0];
        loaded.extend(0x8000_0008_u32.to_be_bytes());
        loaded.extend(0_u32.to_be_bytes());
        let created = Created {
            private: vec![0, 0],
            public: public.clone(),
        };
        let scripted = || Scripted {
            responses: vec![loaded.clone(), response(0, &[])],
            written: Vec::new(),
        };
        let mut tpm = scripted();
        assert!(matches!(
            load(&mut tpm, 0x8000_0001, &created),
            Err(Error::Short("name"))
        ));
        assert_eq!(tpm.written[1], crate::tpm::flush(0x8000_0008));
        let mut tpm = scripted();
        assert!(matches!(
            load_external(&mut tpm, &created.public, OWNER),
            Err(Error::Short("name"))
        ));
        assert_eq!(tpm.written[1], crate::tpm::flush(0x8000_0008));
    }
}
