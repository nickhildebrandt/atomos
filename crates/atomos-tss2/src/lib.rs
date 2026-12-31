// SPDX-License-Identifier: Apache-2.0

//! The TPM Software Stack's binding, `atomos-cryptography`'s alone (decision
//! 0074): the one crate that links tpm2-tss -- its Enhanced System API
//! (`libtss2-esys`), the loader of its transmission interfaces
//! (`libtss2-tctildr`), its marshalling of TPM 2.0's structures
//! (`libtss2-mu`) and its words for a response code (`libtss2-rc`) --, over
//! declarations bindgen generated from tpm2-tss's headers (decision 0422;
//! `cargo xtask binding atomos-tss2` writes them, and the `deps` stage
//! holds them to its generator).
//!
//! The binding is shaped like the ESAPI, not like atomos's use of it
//! (decision 0422 section 2.3): a [`Context`] on one TPM, each command of
//! TCG's TSS 2.0 Enhanced System API Specification that atomos sends a
//! method of it by the command's name, an [`Object`] for each resource the
//! context holds -- a transient object or a session, flushed from the TPM
//! when it is dropped, or a persistent object or an NV index, whose handle
//! the context closes -- and the TPM's structures as TPM 2.0 Part 2
//! marshals them, by `libtss2-mu`: a public area ([`Public`]) and an NV
//! index's ([`NvPublic`]) built and read by their fields, everything else
//! handed in and out as its marshalled bytes. Which parent, which
//! attributes, which policy and which session a command runs in are the
//! dependent's.
//!
//! A context opens on the interface its caller names; a template is built
//! by its fields, and is what the TPM reads back:
//!
//! ```
//! use atomos_tss2::{Parameters, Public, Scheme, Transmission};
//!
//! let resource_manager = Transmission::Device("/dev/tpmrm0".to_owned());
//! assert_eq!(resource_manager.configuration(), "device:/dev/tpmrm0");
//!
//! // A sealed data object's template: named by SHA-256 (0x000b), fixedTPM
//! // and fixedParent, its policy a digest the caller worked out.
//! let template = Public {
//!     name_algorithm: 0x000b,
//!     attributes: 0x0000_0012,
//!     policy: vec![0x5a; 32],
//!     parameters: Parameters::KeyedHash {
//!         scheme: Scheme::NULL,
//!         unique: Vec::new(),
//!     },
//! };
//! let marshalled = template.marshal()?;
//! assert_eq!(Public::unmarshal(&marshalled)?, template);
//! # Ok::<(), atomos_tss2::Error>(())
//! ```
//!
//! Every answer of the library is checked in `raw` and becomes an
//! [`Error`] that names the call, its response code and tpm2-tss's text for
//! it ([`Error::response`] reads the TPM's own code out of it); a secret
//! the TPM answers -- an opened sealed object, an activated credential, its
//! random bytes -- leaves the library's memory into an
//! [`atomos_secret::Bytes`] and is wiped there before it is freed.

#![deny(unsafe_code)]

mod raw;

pub use raw::{Context, Object, Verified};

/// What the stack or the TPM answered where a call did not do its work.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A call of tpm2-tss answered a response code other than success: the
    /// call by its name in tpm2-tss's headers, the code, and tpm2-tss's
    /// words for it (`Tss2_RC_Decode`).
    #[error(transparent)]
    Failed(#[from] atomos_foreign::Failure),
    /// A value handed in does not fit the TPM 2.0 structure it is written
    /// into: what, and its length against the most it holds.
    #[error("{what} of {length} bytes, where it holds at most {most}")]
    Unfit {
        /// The structure, by its name in TPM 2.0 Part 2.
        what: &'static str,
        /// The length handed in.
        length: usize,
        /// The most the structure holds.
        most: usize,
    },
    /// A transmission interface's name that holds a NUL, which C cannot be
    /// handed.
    #[error("the transmission interface {0:?} holds a NUL")]
    Named(String),
    /// A structure the TPM or the caller marshalled that names a type or a
    /// scheme this binding does not build or read.
    #[error("{what} of the type {algorithm:#06x}, which this binding does not {done}")]
    Unknown {
        /// The structure, by its name in TPM 2.0 Part 2.
        what: &'static str,
        /// Its type's TCG identifier (`TPM_ALG_ID`).
        algorithm: u16,
        /// What the binding does not do with it: "build" or "read".
        done: &'static str,
    },
}

/// The layer of a response code (TSS 2.0 Overview, section 6.1.2): the
/// TPM's own, whose codes are TPM 2.0 Part 2's `TPM_RC`.
const TPM_LAYER: i128 = 0;

/// `RC_FMT1` of TPM 2.0 Part 2, section 6.6: the bit of a format-one code.
const FORMAT_ONE: u32 = 0x080;

impl Error {
    /// The TPM's own response code, where the TPM answered one: a
    /// format-one code without its parameter, handle or session number
    /// (TPM 2.0 Part 2, section 6.6: `TPM_RC_VALUE` is 0x084 whichever
    /// parameter it names), a format-zero code -- a warning among them --
    /// as it is. None where tpm2-tss refused the call itself.
    #[must_use]
    pub fn response(&self) -> Option<u32> {
        let Self::Failed(failure) = self else {
            return None;
        };
        let code = u32::try_from(failure.code()).ok()?;
        if i128::from(code >> 16) != TPM_LAYER {
            return None;
        }
        Some(if code & FORMAT_ONE == 0 {
            code
        } else {
            code & (FORMAT_ONE | 0x3f)
        })
    }
}

/// The TPM 2.0 response codes atomos tells apart (TPM 2.0 Part 2, section
/// 6.6), as [`Error::response`] answers them.
pub mod response {
    /// `TPM_RC_ASYMMETRIC`: an asymmetric algorithm not supported.
    pub const ASYMMETRIC: u32 = 0x081;
    /// `TPM_RC_HASH`: a hash algorithm not supported.
    pub const HASH: u32 = 0x083;
    /// `TPM_RC_VALUE`: a value out of range.
    pub const VALUE: u32 = 0x084;
    /// `TPM_RC_HANDLE`: a handle that names nothing.
    pub const HANDLE: u32 = 0x08b;
    /// `TPM_RC_AUTH_FAIL`: the authorization HMAC check failed and the
    /// dictionary-attack counter counted it.
    pub const AUTH_FAIL: u32 = 0x08e;
    /// `TPM_RC_SCHEME`: a scheme not supported.
    pub const SCHEME: u32 = 0x092;
    /// `TPM_RC_SIGNATURE`: the signature is not valid.
    pub const SIGNATURE: u32 = 0x09b;
    /// `TPM_RC_POLICY_FAIL`: a policy check failed.
    pub const POLICY_FAIL: u32 = 0x09d;
    /// `TPM_RC_INTEGRITY`: an integrity check failed.
    pub const INTEGRITY: u32 = 0x09f;
    /// `TPM_RC_BAD_AUTH`: an authorization that is not the entity's, of
    /// an entity the dictionary-attack protection does not count.
    pub const BAD_AUTH: u32 = 0x0a2;
    /// `TPM_RC_CURVE`: a curve not supported.
    pub const CURVE: u32 = 0x0a6;
    /// `TPM_RC_POLICY`: a policy's comparison -- `TPM2_PolicyNV`'s -- did
    /// not hold.
    pub const POLICY: u32 = 0x126;
    /// `TPM_RC_PCR_CHANGED`: a PCR changed while the policy session was
    /// open.
    pub const PCR_CHANGED: u32 = 0x128;
    /// `TPM_RC_NV_DEFINED`: an NV index already defined at the handle.
    pub const NV_DEFINED: u32 = 0x14c;
    /// `TPM_RC_NV_UNINITIALIZED`: an NV index never written.
    pub const NV_UNWRITTEN: u32 = 0x14a;
    /// `TPM_RC_YIELDED`: the TPM yielded; ask again.
    pub const YIELDED: u32 = 0x908;
    /// `TPM_RC_TESTING`: the TPM is testing itself.
    pub const TESTING: u32 = 0x90a;
    /// `TPM_RC_NV_RATE`: the TPM limits its rate of NV writes.
    pub const NV_RATE: u32 = 0x920;
    /// `TPM_RC_LOCKOUT`: the dictionary-attack protection is locked out.
    pub const LOCKOUT: u32 = 0x921;
    /// `TPM_RC_RETRY`: the TPM asks to be asked again.
    pub const RETRY: u32 = 0x922;
    /// `TPM_RC_NV_UNAVAILABLE`: the TPM's NV memory is not available.
    pub const NV_UNAVAILABLE: u32 = 0x923;
}

/// A hierarchy of the TPM, as a command names it by its permanent handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hierarchy {
    /// `TPM_RH_OWNER`, the storage hierarchy.
    Owner,
    /// `TPM_RH_ENDORSEMENT`.
    Endorsement,
    /// `TPM_RH_LOCKOUT`, the dictionary-attack protection's.
    Lockout,
    /// `TPM_RH_NULL`, whose seed a TPM reset changes.
    Null,
}

/// What a command's authorization, or its handle, names: a hierarchy or an
/// object the context holds.
#[derive(Debug, Clone, Copy)]
pub enum Entity<'a> {
    /// A hierarchy.
    Hierarchy(Hierarchy),
    /// A resource of the context.
    Object(&'a Object<'a>),
}

/// The session a command's authorization or parameter encryption runs in:
/// none, the password session (`TPM_RS_PW`) with the entity's value the
/// context holds, or a session the context started.
#[derive(Debug, Clone, Copy)]
pub enum Auth<'a> {
    /// No session.
    None,
    /// The password session.
    Password,
    /// A session started by [`Context::start_auth_session`].
    Session(&'a Object<'a>),
}

/// The kind of session a command starts (`TPM_SE`, TPM 2.0 Part 2, section
/// 6.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {
    /// `TPM_SE_HMAC`.
    Hmac,
    /// `TPM_SE_POLICY`.
    Policy,
    /// `TPM_SE_TRIAL`: a policy's digest worked out, nothing checked.
    Trial,
}

/// The attributes of a session (`TPMA_SESSION`, TPM 2.0 Part 2, section
/// 8.4) this binding sets.
pub mod session {
    /// `continueSession`.
    pub const CONTINUE: u8 = 0x01;
    /// `decrypt`: the command's first parameter is encrypted.
    pub const DECRYPT: u8 = 0x20;
    /// `encrypt`: the response's first parameter is encrypted.
    pub const ENCRYPT: u8 = 0x40;
    /// `audit`: the session audits the command.
    pub const AUDIT: u8 = 0x80;
}

/// A scheme: its algorithm and the digest it signs or derives with, both by
/// their TCG identifiers (`TPM_ALG_ID`); `TPM_ALG_NULL` (0x0010) twice for
/// none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scheme {
    /// The scheme's algorithm.
    pub algorithm: u16,
    /// Its digest.
    pub hash: u16,
}

/// `TPM_ALG_NULL`, TPM 2.0 Part 2's identifier of no algorithm.
pub const NULL: u16 = 0x0010;

impl Scheme {
    /// No scheme.
    pub const NULL: Self = Self {
        algorithm: NULL,
        hash: NULL,
    };
}

/// What a public area's object is, with what is its own (`TPMU_PUBLIC_PARMS`
/// and `TPMU_PUBLIC_ID`, TPM 2.0 Part 2, sections 12.2.3.7 and 11.2.5.4).
/// Its symmetric algorithm, and an ECC key's key derivation scheme, are
/// none: this binding builds no restricted decryption key, whose template
/// comes as its marshalled bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parameters {
    /// An ECC key (`TPM_ALG_ECC`).
    Ecc {
        /// Its scheme.
        scheme: Scheme,
        /// Its curve, by the TCG's identifier (`TPM_ECC_CURVE`).
        curve: u16,
        /// Its point's x, big-endian; empty in a template.
        x: Vec<u8>,
        /// Its point's y, big-endian; empty in a template.
        y: Vec<u8>,
    },
    /// An RSA key (`TPM_ALG_RSA`).
    Rsa {
        /// Its scheme.
        scheme: Scheme,
        /// The bits of its modulus.
        bits: u16,
        /// Its public exponent; 0 for 65537.
        exponent: u32,
        /// Its modulus, big-endian; empty in a template.
        modulus: Vec<u8>,
    },
    /// A keyed-hash object (`TPM_ALG_KEYEDHASH`): a sealed data object
    /// where its scheme is none.
    KeyedHash {
        /// Its scheme.
        scheme: Scheme,
        /// Its unique field; empty in a template.
        unique: Vec<u8>,
    },
    /// An object of another type, read and never built: its type's TCG
    /// identifier.
    Other(u16),
}

/// An object's public area (`TPMT_PUBLIC`, TPM 2.0 Part 2, section
/// 12.2.4), marshalled as a `TPM2B_PUBLIC` by `libtss2-mu`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Public {
    /// The digest its name is taken in (`nameAlg`), by its TCG identifier.
    pub name_algorithm: u16,
    /// Its `TPMA_OBJECT`.
    pub attributes: u32,
    /// Its `authPolicy`; empty for none.
    pub policy: Vec<u8>,
    /// What it is.
    pub parameters: Parameters,
}

impl Public {
    /// The public area as a marshalled `TPM2B_PUBLIC`.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for a field longer than the structure holds;
    /// [`Error::Unknown`] for [`Parameters::Other`]; [`Error::Failed`]
    /// where `Tss2_MU_TPM2B_PUBLIC_Marshal` refuses it.
    pub fn marshal(&self) -> Result<Vec<u8>, Error> {
        raw::public::marshal(self)
    }

    /// The public area a marshalled `TPM2B_PUBLIC` holds, nothing after it.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where `Tss2_MU_TPM2B_PUBLIC_Unmarshal` refuses the
    /// bytes, or they hold more after it.
    pub fn unmarshal(bytes: &[u8]) -> Result<Self, Error> {
        raw::public::unmarshal(bytes)
    }
}

/// An NV index's public area (`TPMS_NV_PUBLIC`, TPM 2.0 Part 2, section
/// 13.5), marshalled by `libtss2-mu`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NvPublic {
    /// Its handle.
    pub index: u32,
    /// The digest its name is taken in, by its TCG identifier.
    pub name_algorithm: u16,
    /// Its `TPMA_NV`.
    pub attributes: u32,
    /// Its `authPolicy`; empty for none.
    pub policy: Vec<u8>,
    /// The size of its data.
    pub size: u16,
}

impl NvPublic {
    /// The public area as a marshalled `TPMS_NV_PUBLIC`.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for a policy longer than a digest; [`Error::Failed`]
    /// where `Tss2_MU_TPMS_NV_PUBLIC_Marshal` refuses it.
    pub fn marshal(&self) -> Result<Vec<u8>, Error> {
        raw::nv::marshal(self)
    }

    /// The public area a marshalled `TPMS_NV_PUBLIC` holds, nothing after
    /// it.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where `Tss2_MU_TPMS_NV_PUBLIC_Unmarshal` refuses
    /// the bytes, or they hold more after it.
    pub fn unmarshal(bytes: &[u8]) -> Result<Self, Error> {
        raw::nv::unmarshal(bytes)
    }
}

/// A signature the TPM made (`TPMT_SIGNATURE`, TPM 2.0 Part 2, section
/// 11.3.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signature {
    /// ECDSA: its digest, by its TCG identifier, and its two integers,
    /// big-endian.
    Ecdsa {
        /// The digest it signs.
        hash: u16,
        /// `r`.
        r: Vec<u8>,
        /// `s`.
        s: Vec<u8>,
    },
    /// RSASSA PKCS#1 v1.5.
    Rsassa(RsaSignature),
    /// A signature of another scheme, by its TCG identifier.
    Other(u16),
}

/// An RSASSA PKCS#1 v1.5 signature over the digest named: one handed to the
/// TPM to check (`TPM2_VerifySignature`, `TPM2_PolicySigned`), or one it
/// made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaSignature {
    /// The digest it signs, by its TCG identifier.
    pub hash: u16,
    /// The signature, big-endian, the modulus's length.
    pub signature: Vec<u8>,
}

/// An attestation as the TPM signed it: the marshalled `TPM2B_ATTEST` and
/// the marshalled `TPMT_SIGNATURE` over its `TPMS_ATTEST`, the TPM's own
/// bytes as the stack received them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attested {
    /// The `TPM2B_ATTEST`.
    pub attested: Vec<u8>,
    /// The `TPMT_SIGNATURE`.
    pub signature: Vec<u8>,
}

/// What `TPM2_GetCapability` answered (`TPMS_CAPABILITY_DATA`, TPM 2.0 Part
/// 2, section 10.10.2), of the capabilities atomos asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Capability {
    /// `TPM_CAP_TPM_PROPERTIES`: each property with its value.
    Properties(Vec<(u32, u32)>),
    /// `TPM_CAP_COMMANDS`: each command's `TPMA_CC`, its code in its low
    /// sixteen bits.
    Commands(Vec<u32>),
    /// Another capability, by its identifier, its data not read.
    Other(u32),
}

/// The TPM's time and clock (`TPMS_TIME_INFO`, TPM 2.0 Part 2, section
/// 10.11.6), as `TPM2_ReadClock` answers them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Time {
    /// Milliseconds since the TPM's last `_TPM_Init` or `TPM2_Startup`.
    pub time: u64,
    /// Milliseconds the TPM has been powered, since it was cleared; never
    /// set back while `safe` holds.
    pub clock: u64,
    /// TPM resets since it was cleared.
    pub reset_count: u32,
    /// TPM restarts since its last reset.
    pub restart_count: u32,
    /// Whether no clock greater than this one was ever reported.
    pub safe: bool,
}

/// The kind of transmission interface a context speaks to its TPM by, and
/// where: tpm2-tss's names of its interfaces, which its loader loads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transmission {
    /// A character device: `/dev/tpmrm0`, the kernel's resource manager.
    Device(String),
    /// `swtpm` serving on `host`, its commands at `port` and its control
    /// channel at the next: a test's own TPM, behind the tests' feature
    /// `tpm-emulator` (C-CRYPTO-3's `testing-only`), so that no shipped
    /// program holds a way to a TPM on a network port.
    #[cfg(feature = "tpm-emulator")]
    Swtpm {
        /// Its host.
        host: String,
        /// Its port.
        port: u16,
    },
}

impl Transmission {
    /// tpm2-tss's configuration of the interface (`Tss2_TctiLdr_Initialize`'s
    /// name): `device:<path>`, `swtpm:host=<host>,port=<port>`.
    #[must_use]
    pub fn configuration(&self) -> String {
        match self {
            Self::Device(path) => format!("device:{path}"),
            #[cfg(feature = "tpm-emulator")]
            Self::Swtpm { host, port } => format!("swtpm:host={host},port={port}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Transmission, response};

    /// A failure of `call` answered `code`.
    fn failed(code: u32) -> Error {
        Error::Failed(atomos_foreign::Failure::new("Esys_Sign", code, "said"))
    }

    /// Verifies: REQ-TPM-6. Technique: partition -- a format-one code of
    /// each place it names and of none, a format-zero code and a warning,
    /// another layer's code, and an error of the binding's own. Oracle: TPM
    /// 2.0 Part 2, section 6.6 (`RC_FMT1`, the parameter, handle and
    /// session numbers in bits 6 to 11) and the TSS 2.0 Overview's layers.
    #[test]
    fn the_tpm_s_response_is_read_without_the_place_it_names() {
        // TPM_RC_VALUE of parameter 1 (0x1c4), of handle 1 (0x184), alone.
        for code in [0x1c4, 0x184, 0x084] {
            assert_eq!(failed(code).response(), Some(response::VALUE), "{code:#x}");
        }
        // TPM_RC_POLICY_FAIL of session 1 (0x99d).
        assert_eq!(failed(0x99d).response(), Some(response::POLICY_FAIL));
        assert_eq!(failed(0x128).response(), Some(response::PCR_CHANGED));
        assert_eq!(failed(0x921).response(), Some(response::LOCKOUT));
        // The ESAPI's own layer (7) and the marshalling's (9).
        assert_eq!(failed(0x0007_000b).response(), None);
        assert_eq!(failed(0x0009_0004).response(), None);
        assert_eq!(Error::Named("a\0b".to_owned()).response(), None);
    }

    /// Verifies: REQ-TPM-6. Technique: partition, each interface. Oracle:
    /// tpm2-tss's `Tss2_TctiLdr_Initialize(3)`: `<name>:<configuration>`,
    /// the device's path, swtpm's `host=` and `port=`.
    #[test]
    fn an_interface_is_named_as_tpm2_tss_s_loader_reads_it() {
        assert_eq!(
            Transmission::Device("/dev/tpmrm0".to_owned()).configuration(),
            "device:/dev/tpmrm0"
        );
        #[cfg(feature = "tpm-emulator")]
        assert_eq!(
            Transmission::Swtpm {
                host: "127.0.0.1".to_owned(),
                port: 2321
            }
            .configuration(),
            "swtpm:host=127.0.0.1,port=2321"
        );
    }
}
