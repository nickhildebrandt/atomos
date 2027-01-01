// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A key whose private part is never in the process: an elliptic curve key
//! of OpenSSL's whose signatures OpenSSL asks of a provider of this
//! module's, which hands the whole content to be signed -- never a digest of
//! it -- to the Rust that made the key ([`Forward`]), and answers OpenSSL
//! with the signature that returns. What signs is a holder elsewhere; the
//! [`ForwardedKey`] holds the public key and the way to its holder alone,
//! so that nothing of the private key can be read, exported or encoded out
//! of it.
//!
//! # The provider
//!
//! One provider, `atomos-forwarding`, built in (`OSSL_PROVIDER_add_builtin`)
//! and loaded into a library context of its own, the only provider there:
//! its key management answers to the names of OpenSSL's elliptic curve
//! keys (`EC`, `id-ecPublicKey`), so that libssl takes its keys as the
//! certificate's kind, and it would answer a fetch of those names in a
//! context holding OpenSSL's own provider too -- in its own context, no
//! fetch of the default context's ever reaches it. Its keys sign by one
//! signature algorithm, named for it alone (`ATOMOS-FORWARDED-ECDSA`,
//! which the key management names for the signature operation): libssl's
//! fetch of it in its own context finds none, and OpenSSL then fetches it
//! from the key's own provider (`crypto/evp/m_sigver.c`, `do_sigver_init`'s
//! second iteration), so a forwarded key's signature is never asked of
//! OpenSSL's own ECDSA, which would hold the public key alone.
//!
//! The signature offers the digest-sign functions alone
//! (`OSSL_FUNC_signature_digest_sign_init` and `_digest_sign`): OpenSSL
//! hands the one-shot `EVP_DigestSign` its whole input, which for TLS's
//! `CertificateVerify` is the to-be-signed content libssl builds
//! (`ssl/statem/statem_lib.c`, `get_cert_verify_tbs_data` and
//! `tls_construct_cert_verify`), so the holder is asked with what it can
//! check, never with a digest it could not.
//!
//! # The callbacks
//!
//! OpenSSL calls the functions of the two dispatch tables, each an
//! `extern "C"` function of the type its number declares, whose body runs
//! contained (`atomos_foreign::contain`, decision 0422 section 5.1): a
//! panic never reaches OpenSSL; the callback answers the value OpenSSL
//! reads as a failure, and the panic is kept in this thread's slot, which
//! is resumed on the same thread once the call into OpenSSL that called
//! back has returned (`resume`: by [`ForwardedKey::new`], by the session
//! that took the key, and by a TLS session's call that failed). OpenSSL
//! calls a provider on the thread that called it -- inside an asynchronous
//! job too, which runs on that thread's stack of its own -- so the slot is
//! the caller's (OS-13).
//!
//! # Waiting
//!
//! A holder answers over a connection; while it has not, a session that
//! runs in OpenSSL's asynchronous mode pauses its job on the connection's
//! descriptors ([`Job::pause_until_readable`]), and its caller is told to
//! wait for them (`SSL_ERROR_WANT_ASYNC`, `SSL_get_all_async_fds`); a
//! session that does not waits where it is, within the deadline its
//! [`Forward`] keeps. A job runs on a stack of this module's size
//! ([`JOB_STACK`]), and is resumed on the thread it paused on alone (OS-13).

use core::ffi::{CStr, c_char, c_int, c_void};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread::ThreadId;

use atomos_foreign::{Caught, contain};

use crate::error::{ErrorStack, Refusal};
use crate::nid::Nid;
use crate::pkey::{HasPublic, PKey, PKeyRef};
use crate::raw::foreign::ForeignType;
use crate::raw::sys as ffi;
use crate::{cvt, cvt_p};

/// The provider's name, as OpenSSL registers and loads it.
const PROVIDER: &CStr = c"atomos-forwarding";

/// The names the key management answers to: OpenSSL's elliptic curve keys'
/// (`providers/implementations/include/prov/names.h`, `PROV_NAMES_EC`), so
/// that libssl takes a forwarded key as a certificate's of that kind
/// (`ssl_cert_lookup_by_pkey`).
const KEY_NAMES: &CStr = c"EC:id-ecPublicKey:1.2.840.10045.2.1";

/// The one name of the signature algorithm a forwarded key signs by: no
/// provider but this one has it.
const SIGNATURE_NAME: &CStr = c"ATOMOS-FORWARDED-ECDSA";

/// The property both algorithms are defined with.
const PROPERTIES: &CStr = c"provider=atomos-forwarding";

/// The parameter a key's making hands its [`Forward`] in by: the number it
/// is registered under ([`HANDED`]), eight bytes, big-endian.
const HOLDER: &CStr = c"atomos-holder";

/// The digest a forwarded signature is made with: the curve's own under
/// TLS 1.3 (RFC 8446 section 4.2.3, `ecdsa_secp384r1_sha384`), either
/// under TLS 1.2's signature schemes, which bind no curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Digest {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
}

impl Digest {
    /// The digest OpenSSL names `name`, by any of its names
    /// (`providers/implementations/include/prov/names.h`,
    /// `PROV_NAMES_SHA2_256` and `PROV_NAMES_SHA2_384`); none for another.
    fn named(name: &[u8]) -> Option<Self> {
        match name {
            b"SHA2-256" | b"SHA-256" | b"SHA256" | b"2.16.840.1.101.3.4.2.1" => Some(Self::Sha256),
            b"SHA2-384" | b"SHA-384" | b"SHA384" | b"2.16.840.1.101.3.4.2.2" => Some(Self::Sha384),
            _ => None,
        }
    }

    /// Its name, as OpenSSL's key parameter `default-digest` says it: the
    /// first of OpenSSL's names for it, the one the base line's proof holds
    /// to its known answer. OpenSSL hands it back to the signature as the
    /// digest of a digest-sign asked without one
    /// (`EVP_DigestSignInit_ex`, `crypto/evp/m_sigver.c`); a digest's NID
    /// is not read from it in the provider's context, which holds no
    /// digest, whatever name it says.
    fn word(self) -> &'static CStr {
        match self {
            Self::Sha256 => c"SHA2-256",
            Self::Sha384 => c"SHA2-384",
        }
    }
}

/// The curve of a forwarded key: the two TLS 1.3's signature schemes bind
/// ECDSA to with their digest (RFC 8446 section 4.2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Curve {
    /// NIST P-256, `secp256r1`.
    P256,
    /// NIST P-384, `secp384r1`.
    P384,
}

impl Curve {
    /// The curve of `nid`, where it is one of the two.
    fn of(nid: Nid) -> Option<Self> {
        match nid {
            Nid::X9_62_PRIME256V1 => Some(Self::P256),
            Nid::SECP384R1 => Some(Self::P384),
            _ => None,
        }
    }

    /// The curve OpenSSL's group parameter names `name`, by any of its
    /// names (`crypto/ec/ec_curve.c`, `curve_list`; NIST's).
    fn named(name: &[u8]) -> Option<Self> {
        match name {
            b"prime256v1" | b"secp256r1" | b"P-256" => Some(Self::P256),
            b"secp384r1" | b"P-384" => Some(Self::P384),
            _ => None,
        }
    }

    /// Its short name, as OpenSSL's group parameter writes it.
    fn word(self) -> &'static CStr {
        match self {
            Self::P256 => c"prime256v1",
            Self::P384 => c"secp384r1",
        }
    }

    /// The length of its public point in SEC 1's uncompressed form
    /// (section 2.3.3): the byte 0x04 and both coordinates.
    fn point_length(self) -> usize {
        1 + 2 * self.field_bytes()
    }

    /// The bytes of a coordinate.
    fn field_bytes(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
        }
    }

    /// Its size in bits.
    fn bits(self) -> c_int {
        match self {
            Self::P256 => 256,
            Self::P384 => 384,
        }
    }

    /// The security it gives, in bits (NIST SP 800-57 Part 1, table 2).
    fn security_bits(self) -> c_int {
        match self {
            Self::P256 => 128,
            Self::P384 => 192,
        }
    }

    /// The longest ECDSA signature of the curve in DER (RFC 3279 section
    /// 2.2.3): a sequence of two integers, each a byte longer than a
    /// coordinate where its first bit is set.
    #[must_use]
    pub fn largest_signature(self) -> usize {
        2 + 2 * (2 + 1 + self.field_bytes())
    }

    /// The digest TLS 1.3 binds the curve to.
    fn digest(self) -> Digest {
        match self {
            Self::P256 => Digest::Sha256,
            Self::P384 => Digest::Sha384,
        }
    }
}

/// What a forwarded key's signatures are asked of: the Rust side of the
/// holder.
pub trait Forward: Send + Sync {
    /// Whether it signs with `digest`: a session's signature scheme that
    /// names another is not offered by the key (`check_cert_usable`'s
    /// `EVP_PKEY_digestsign_supports_digest`).
    fn signs_with(&self, digest: Digest) -> bool;

    /// The ECDSA signature, DER, of `content` under `digest`, as the holder
    /// makes it; or why there is none, which OpenSSL's errors then say.
    ///
    /// # Errors
    ///
    /// [`Unsigned`]: the reason the holder gave, or why it was not reached
    /// in time.
    fn sign(&self, digest: Digest, content: &[u8]) -> Result<Vec<u8>, Unsigned>;
}

atomos_error::error! {
    /// Why a [`Forward`] gave no signature, which OpenSSL's error queue then
    /// says for the call that asked.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unsigned {
        /// Its reason, said whole by the forward: the holder's refusal, or a
        /// holder not reached in time.
        #[error("{why}")]
        Said {
            /// The reason.
            why: String,
        },
    }
}

/// The tag of a forwarded key: it holds its public part, imported at its
/// making, and no private part -- that is its holder's.
#[derive(Debug)]
pub enum Forwarded {}

// SAFETY: OS-11: a forwarded key is made only by `ForwardedKey::new`, from
// a public point, which the key management imports and answers for.
unsafe impl HasPublic for Forwarded {}

/// A key OpenSSL signs with through its holder: OpenSSL's `EVP_PKEY` of the
/// `atomos-forwarding` provider, holding a public key and a [`Forward`].
pub struct ForwardedKey {
    key: PKey<Forwarded>,
    curve: Curve,
}

impl fmt::Debug for ForwardedKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ForwardedKey")
            .field("curve", &self.curve)
            .finish_non_exhaustive()
    }
}

impl ForwardedKey {
    /// `OSSL_PROVIDER_add_builtin()`, `OSSL_PROVIDER_load()`
    /// (`openssl/provider.h`), `EVP_PKEY_CTX_new_from_name()`,
    /// `EVP_PKEY_fromdata_init()` and `EVP_PKEY_fromdata()`
    /// (`openssl/evp.h`): the key of `public`'s point, signing through
    /// `forward`.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unsupported`] where `public` is no key of P-256 or P-384;
    /// OpenSSL's, where it would not load the provider or make the key.
    #[doc(alias = "OSSL_PROVIDER_add_builtin")]
    #[doc(alias = "OSSL_PROVIDER_load")]
    #[doc(alias = "EVP_PKEY_fromdata")]
    pub fn new<T: HasPublic>(
        public: &PKeyRef<T>,
        forward: Arc<dyn Forward>,
    ) -> Result<Self, ErrorStack> {
        let curve = public.ec_curve().and_then(Curve::of).ok_or_else(|| {
            ErrorStack::refused(Refusal::Unsupported(
                "a forwarded key of a curve other than P-256 and P-384",
            ))
        })?;
        let point = public.ec_public_point()?;
        let context = context()?;
        // Ordering: Relaxed -- a number of its own for each key: a read-modify-write hands
        // each caller another, and the number orders no other memory.
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        handed().insert(number, forward);
        let made = made(context, curve, &point, number);
        handed().remove(&number);
        resume();
        Ok(Self { key: made?, curve })
    }

    /// The curve of its key.
    #[must_use]
    pub fn curve(&self) -> Curve {
        self.curve
    }

    /// `EVP_PKEY_eq()` (`openssl/evp.h`): whether `other` is the public
    /// key this key signs for.
    #[doc(alias = "EVP_PKEY_eq")]
    #[must_use]
    pub fn public_eq<U: HasPublic>(&self, other: &PKeyRef<U>) -> bool {
        let equal = self.key.public_eq(other);
        resume();
        equal
    }

    /// OpenSSL's key, for the session that signs with it.
    pub(crate) fn key(&self) -> &PKeyRef<Forwarded> {
        &self.key
    }
}

/// The key of `curve` and `point` in `context`, its [`Forward`] the one
/// handed under `number`.
fn made(
    context: &Context,
    curve: Curve,
    point: &[u8],
    number: u64,
) -> Result<PKey<Forwarded>, ErrorStack> {
    let number = number.to_be_bytes();
    let mut params = [
        // SAFETY: OS-7: a static C string, and the curve's name, which
        // live as long as the array. OS-6: each value is borrowed with its
        // length, and only read.
        unsafe {
            ffi::OSSL_PARAM_construct_utf8_string(
                c"group".as_ptr(),
                curve.word().as_ptr().cast_mut(),
                curve.word().count_bytes(),
            )
        },
        // SAFETY: OS-7: a static C string. OS-6: the point's bytes with
        // their length, which live as long as the array, and only read.
        unsafe {
            ffi::OSSL_PARAM_construct_octet_string(
                c"pub".as_ptr(),
                point.as_ptr().cast_mut().cast(),
                point.len(),
            )
        },
        // SAFETY: OS-7: a static C string. OS-6: the number's bytes with
        // their length, which live as long as the array, and only read.
        unsafe {
            ffi::OSSL_PARAM_construct_octet_string(
                HOLDER.as_ptr(),
                number.as_ptr().cast_mut().cast(),
                number.len(),
            )
        },
        // SAFETY: OS-1: the array's end, which takes nothing.
        unsafe { ffi::OSSL_PARAM_construct_end() },
    ];
    // SAFETY: OS-2: initialised by `context`. OS-3: the library context is
    // the process's, live for ever. OS-7: static C strings. OS-4: checked for
    // null, and owned at once so that it is freed on every path.
    let made_context = cvt_p(unsafe {
        ffi::EVP_PKEY_CTX_new_from_name(context.0, KEY_NAMES_FIRST.as_ptr(), ptr::null())
    })?;
    // SAFETY: OS-4, OS-5: the context's one reference, owned once.
    let owned = unsafe { crate::pkey_ctx::PkeyCtx::<()>::from_ptr(made_context) };
    // SAFETY: OS-3: the context is live, owned above.
    cvt(unsafe { ffi::EVP_PKEY_fromdata_init(owned.as_ptr()) })?;
    let mut key: *mut ffi::EVP_PKEY = ptr::null_mut();
    // SAFETY: OS-3: the context and the parameters are live for the call;
    // OpenSSL writes the key it made to `key`, and reads the parameters
    // alone, through a pointer its header declares without `const`.
    cvt(unsafe {
        ffi::EVP_PKEY_fromdata(
            owned.as_ptr(),
            &raw mut key,
            ffi::EVP_PKEY_KEYPAIR,
            params.as_mut_ptr(),
        )
    })?;
    // SAFETY: OS-4: checked for null; `fromdata` hands its one reference
    // over. OS-11: the key management imported its public part.
    Ok(unsafe { PKey::from_ptr(cvt_p(key)?) })
}

/// The first of the key management's names, which a key is made by.
const KEY_NAMES_FIRST: &CStr = c"EC";

/// The library context the provider is the one provider of, made and
/// loaded once for the process and never freed: OpenSSL's keys of it
/// reach it while they live.
struct Context(*mut ffi::OSSL_LIB_CTX);

// SAFETY: OS-9: a library context is OpenSSL's object of many threads
// (openssl-threads(7): "OSSL_LIB_CTX ... can be shared"), and the pointer is
// never freed.
unsafe impl Send for Context {}
// SAFETY: OS-9: as above.
unsafe impl Sync for Context {}

/// The context, made and the provider loaded into it on the first call.
fn context() -> Result<&'static Context, ErrorStack> {
    static CONTEXT: OnceLock<Context> = OnceLock::new();
    crate::raw::kept(&CONTEXT, || {
        crate::init();
        // SAFETY: OS-2: initialised above. OS-4: checked for null; the
        // context is the process's for ever (`Context`).
        let made = cvt_p(unsafe { ffi::OSSL_LIB_CTX_new() })?;
        // SAFETY: OS-3: the context is live. OS-7: a static C string.
        // OS-8: `initialised` is of the type `OSSL_provider_init_fn`
        // declares, and reaches nothing but the static tables.
        cvt(unsafe { ffi::OSSL_PROVIDER_add_builtin(made, PROVIDER.as_ptr(), Some(initialised)) })?;
        // SAFETY: OS-3: the context is live. OS-7: a static C string.
        // OS-4: checked for null; the provider stays loaded for the
        // context's life, which is the process's.
        cvt_p(unsafe { ffi::OSSL_PROVIDER_load(made, PROVIDER.as_ptr()) })?;
        Ok(Context(made))
    })
}

/// The next number a [`Forward`] is handed under.
static NEXT: AtomicU64 = AtomicU64::new(1);

/// The [`Forward`]s handed to the key management, each under its number
/// from its making's start to its end: the parameter [`HOLDER`] names it,
/// and the import takes a reference of its own.
fn handed() -> std::sync::MutexGuard<'static, BTreeMap<u64, Arc<dyn Forward>>> {
    static HANDED: Mutex<BTreeMap<u64, Arc<dyn Forward>>> = Mutex::new(BTreeMap::new());
    HANDED.lock().unwrap_or_else(PoisonError::into_inner)
}

thread_local! {
    /// This thread's slot for a callback's panic (OS-13).
    static CAUGHT: Caught = const { Caught::new() };
}

/// Resumes a panic one of this module's callbacks raised on this thread,
/// once the call into OpenSSL that called it has returned.
pub(crate) fn resume() {
    CAUGHT.with(Caught::resume);
}

/// `body`'s answer, contained: a panic is kept in this thread's slot and
/// answered as `failure`.
fn contained<T>(failure: T, body: impl FnOnce() -> T) -> T {
    CAUGHT.with(|caught| contain(caught, failure, body))
}

/// What a key of the key management holds.
struct KeyData {
    /// Its curve, once imported.
    curve: Option<Curve>,
    /// Its public point, uncompressed, once imported.
    point: Vec<u8>,
    /// Its holder, where it was made to sign.
    forward: Option<Arc<dyn Forward>>,
}

/// A signature's context: the key's holder and the digest it was begun
/// with.
struct Signing {
    /// The holder and the key's curve, once begun.
    begun: Option<(Arc<dyn Forward>, Curve, Digest)>,
}

/// The provider's entry (`OSSL_provider_init_fn`): its one table of
/// functions out, no context of its own.
// SAFETY: OS-8: called by OpenSSL with `out` and `context` writable for the
// call, as `provider.h` declares the entry.
unsafe extern "C" fn initialised(
    _handle: *const ffi::OSSL_CORE_HANDLE,
    _into: *const ffi::OSSL_DISPATCH,
    out: *mut *const ffi::OSSL_DISPATCH,
    context: *mut *mut c_void,
) -> c_int {
    contained(0, || {
        // SAFETY: OS-8: OpenSSL's place for the table, writable during the
        // call; the table is static.
        unsafe { *out = PROVIDER_FUNCTIONS.0.as_ptr() };
        // SAFETY: OS-8: OpenSSL's place for the provider's context,
        // writable during the call.
        unsafe { *context = ptr::null_mut() };
        1
    })
}

/// A table OpenSSL reads and never writes, of entries that point at
/// static data alone.
#[repr(transparent)]
struct Table<T, const N: usize>([T; N]);

// SAFETY: OS-9: the table is immutable, and its pointers lead to static C
// strings, static tables and functions, which every thread may read.
unsafe impl<T, const N: usize> Sync for Table<T, N> {}

/// A function as an entry of a dispatch table holds it, `void (*)(void)`.
// SAFETY: OS-8: the type `core_dispatch.h` declares an entry's function by;
// nothing is called through it, OpenSSL casts it back to its number's type.
type Untyped = unsafe extern "C" fn();

/// The end of a dispatch table.
const END: ffi::OSSL_DISPATCH = ffi::OSSL_DISPATCH {
    function_id: 0,
    function: None,
};

/// The provider's functions: which algorithms it offers.
static PROVIDER_FUNCTIONS: Table<ffi::OSSL_DISPATCH, 2> = Table([
    ffi::OSSL_DISPATCH {
        function_id: ffi::OSSL_FUNC_PROVIDER_QUERY_OPERATION,
        // SAFETY: OS-8: an entry of a dispatch table holds a function as
        // `void (*)(void)`, which OpenSSL casts back to the type the number
        // declares (core_dispatch.h's `OSSL_FUNC_provider_query_operation`);
        // the function is of that type, which the cast keeps (both are
        // nullable pointers of one size), so the call OpenSSL makes is to the
        // function as declared. Each entry is written out, as raw/quic's are:
        // a function of another type fails the build.
        function: unsafe {
            std::mem::transmute::<ffi::OSSL_FUNC_provider_query_operation_fn, Option<Untyped>>(
                Some(query_operation),
            )
        },
    },
    END,
]);

/// The key management's functions.
static KEY_FUNCTIONS: Table<ffi::OSSL_DISPATCH, 10> = Table([
    ffi::OSSL_DISPATCH {
        function_id: ffi::OSSL_FUNC_KEYMGMT_NEW,
        // SAFETY: OS-8: as the first entry's, for `keymgmt_new`.
        function: unsafe {
            std::mem::transmute::<ffi::OSSL_FUNC_keymgmt_new_fn, Option<Untyped>>(Some(key_new))
        },
    },
    ffi::OSSL_DISPATCH {
        function_id: ffi::OSSL_FUNC_KEYMGMT_FREE,
        // SAFETY: OS-8: as the first entry's, for `keymgmt_free`.
        function: unsafe {
            std::mem::transmute::<ffi::OSSL_FUNC_keymgmt_free_fn, Option<Untyped>>(Some(key_free))
        },
    },
    ffi::OSSL_DISPATCH {
        function_id: ffi::OSSL_FUNC_KEYMGMT_HAS,
        // SAFETY: OS-8: as the first entry's, for `keymgmt_has`.
        function: unsafe {
            std::mem::transmute::<ffi::OSSL_FUNC_keymgmt_has_fn, Option<Untyped>>(Some(key_has))
        },
    },
    ffi::OSSL_DISPATCH {
        function_id: ffi::OSSL_FUNC_KEYMGMT_MATCH,
        // SAFETY: OS-8: as the first entry's, for `keymgmt_match`.
        function: unsafe {
            std::mem::transmute::<ffi::OSSL_FUNC_keymgmt_match_fn, Option<Untyped>>(Some(key_match))
        },
    },
    ffi::OSSL_DISPATCH {
        function_id: ffi::OSSL_FUNC_KEYMGMT_IMPORT,
        // SAFETY: OS-8: as the first entry's, for `keymgmt_import`.
        function: unsafe {
            std::mem::transmute::<ffi::OSSL_FUNC_keymgmt_import_fn, Option<Untyped>>(Some(
                key_import,
            ))
        },
    },
    ffi::OSSL_DISPATCH {
        function_id: ffi::OSSL_FUNC_KEYMGMT_IMPORT_TYPES,
        // SAFETY: OS-8: as the first entry's, for `keymgmt_import_types`.
        function: unsafe {
            std::mem::transmute::<ffi::OSSL_FUNC_keymgmt_import_types_fn, Option<Untyped>>(Some(
                key_import_types,
            ))
        },
    },
    ffi::OSSL_DISPATCH {
        function_id: ffi::OSSL_FUNC_KEYMGMT_GET_PARAMS,
        // SAFETY: OS-8: as the first entry's, for `keymgmt_get_params`.
        function: unsafe {
            std::mem::transmute::<ffi::OSSL_FUNC_keymgmt_get_params_fn, Option<Untyped>>(Some(
                key_get_params,
            ))
        },
    },
    ffi::OSSL_DISPATCH {
        function_id: ffi::OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,
        // SAFETY: OS-8: as the first entry's, for `keymgmt_gettable_params`.
        function: unsafe {
            std::mem::transmute::<ffi::OSSL_FUNC_keymgmt_gettable_params_fn, Option<Untyped>>(Some(
                key_gettable_params,
            ))
        },
    },
    ffi::OSSL_DISPATCH {
        function_id: ffi::OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME,
        // SAFETY: OS-8: as the first entry's, for `keymgmt_query_operation_name`.
        function: unsafe {
            std::mem::transmute::<ffi::OSSL_FUNC_keymgmt_query_operation_name_fn, Option<Untyped>>(
                Some(key_operation_name),
            )
        },
    },
    END,
]);

/// The signature's functions: a context, and the one-shot digest-sign.
static SIGNATURE_FUNCTIONS: Table<ffi::OSSL_DISPATCH, 5> = Table([
    ffi::OSSL_DISPATCH {
        function_id: ffi::OSSL_FUNC_SIGNATURE_NEWCTX,
        // SAFETY: OS-8: as the first entry's, for `signature_newctx`.
        function: unsafe {
            std::mem::transmute::<ffi::OSSL_FUNC_signature_newctx_fn, Option<Untyped>>(Some(
                signing_new,
            ))
        },
    },
    ffi::OSSL_DISPATCH {
        function_id: ffi::OSSL_FUNC_SIGNATURE_FREECTX,
        // SAFETY: OS-8: as the first entry's, for `signature_freectx`.
        function: unsafe {
            std::mem::transmute::<ffi::OSSL_FUNC_signature_freectx_fn, Option<Untyped>>(Some(
                signing_free,
            ))
        },
    },
    ffi::OSSL_DISPATCH {
        function_id: ffi::OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,
        // SAFETY: OS-8: as the first entry's, for `signature_digest_sign_init`.
        function: unsafe {
            std::mem::transmute::<ffi::OSSL_FUNC_signature_digest_sign_init_fn, Option<Untyped>>(
                Some(digest_sign_init),
            )
        },
    },
    ffi::OSSL_DISPATCH {
        function_id: ffi::OSSL_FUNC_SIGNATURE_DIGEST_SIGN,
        // SAFETY: OS-8: as the first entry's, for `signature_digest_sign`.
        function: unsafe {
            std::mem::transmute::<ffi::OSSL_FUNC_signature_digest_sign_fn, Option<Untyped>>(Some(
                digest_sign,
            ))
        },
    },
    END,
]);

/// The algorithm of `names` and `functions`, under the provider's property.
const fn algorithm<const N: usize>(
    names: &'static CStr,
    functions: &'static Table<ffi::OSSL_DISPATCH, N>,
) -> ffi::OSSL_ALGORITHM {
    ffi::OSSL_ALGORITHM {
        algorithm_names: names.as_ptr(),
        property_definition: PROPERTIES.as_ptr(),
        implementation: functions.0.as_ptr(),
        algorithm_description: ptr::null(),
    }
}

/// The empty algorithm that ends a list.
const NO_ALGORITHM: ffi::OSSL_ALGORITHM = ffi::OSSL_ALGORITHM {
    algorithm_names: ptr::null(),
    property_definition: ptr::null(),
    implementation: ptr::null(),
    algorithm_description: ptr::null(),
};

/// The key management offered.
static KEY_MANAGEMENT: Table<ffi::OSSL_ALGORITHM, 2> =
    Table([algorithm(KEY_NAMES, &KEY_FUNCTIONS), NO_ALGORITHM]);

/// The signature offered.
static SIGNATURES: Table<ffi::OSSL_ALGORITHM, 2> = Table([
    algorithm(SIGNATURE_NAME, &SIGNATURE_FUNCTIONS),
    NO_ALGORITHM,
]);

/// `OSSL_FUNC_provider_query_operation`: the algorithms of `operation`,
/// static, so that OpenSSL may keep them (`no_store` 0); none for another.
// SAFETY: OS-8: called by OpenSSL with `no_store` writable for the call.
unsafe extern "C" fn query_operation(
    _context: *mut c_void,
    operation: c_int,
    no_store: *mut c_int,
) -> *const ffi::OSSL_ALGORITHM {
    contained(ptr::null(), || {
        if !no_store.is_null() {
            // SAFETY: OS-8: OpenSSL's place, writable during the call.
            unsafe { *no_store = 0 };
        }
        match operation {
            ffi::OSSL_OP_KEYMGMT => KEY_MANAGEMENT.0.as_ptr(),
            ffi::OSSL_OP_SIGNATURE => SIGNATURES.0.as_ptr(),
            _ => ptr::null(),
        }
    })
}

/// A key data pointer of the key management's, borrowed for the call.
///
/// # Safety
///
/// `data` is null, or a pointer `key_new` made and `key_free` has not freed.
// SAFETY: OS-8: its `# Safety` says what the caller holds.
unsafe fn key_data<'a>(data: *const c_void) -> Option<&'a KeyData> {
    // SAFETY: OS-8: the caller's contract; OpenSSL hands each key's data to
    // one call that changes it at a time (`import`), and reads it from many
    // otherwise.
    unsafe { data.cast::<KeyData>().as_ref() }
}

/// `OSSL_FUNC_keymgmt_new`: an empty key, to be imported.
// SAFETY: OS-8: called by OpenSSL, which frees the answer by `key_free`.
unsafe extern "C" fn key_new(_context: *mut c_void) -> *mut c_void {
    contained(ptr::null_mut(), || {
        Box::into_raw(Box::new(KeyData {
            curve: None,
            point: Vec::new(),
            forward: None,
        }))
        .cast()
    })
}

/// `OSSL_FUNC_keymgmt_free`: the key let go.
// SAFETY: OS-8: called by OpenSSL once for each pointer `key_new` made, or
// with null.
unsafe extern "C" fn key_free(data: *mut c_void) {
    contained((), || {
        if !data.is_null() {
            // SAFETY: OS-5: a pointer `key_new` boxed, freed once, here.
            drop(unsafe { Box::from_raw(data.cast::<KeyData>()) });
        }
    });
}

/// Whether `selection` names a part.
fn selects(selection: c_int, part: c_int) -> bool {
    selection & part != 0
}

/// `OSSL_FUNC_keymgmt_has`: whether the key holds every part `selection`
/// names -- the private one meaning a holder that signs.
// SAFETY: OS-8: called by OpenSSL with a key `key_new` made, or null.
unsafe extern "C" fn key_has(data: *const c_void, selection: c_int) -> c_int {
    contained(0, || {
        // SAFETY: OS-8: the function's contract.
        let Some(key) = (unsafe { key_data(data) }) else {
            return 0;
        };
        let held = (!selects(selection, ffi::OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS)
            || key.curve.is_some())
            && (!selects(selection, ffi::OSSL_KEYMGMT_SELECT_PUBLIC_KEY) || !key.point.is_empty())
            && (!selects(selection, ffi::OSSL_KEYMGMT_SELECT_PRIVATE_KEY) || key.forward.is_some());
        c_int::from(held)
    })
}

/// `OSSL_FUNC_keymgmt_match`: whether two keys are one in the parts
/// `selection` names -- a forwarded key's private part is its public
/// one's, so a match of it is one of the points.
// SAFETY: OS-8: called by OpenSSL with two keys `key_new` made.
unsafe extern "C" fn key_match(
    first: *const c_void,
    second: *const c_void,
    selection: c_int,
) -> c_int {
    contained(0, || {
        // SAFETY: OS-8: the function's contract.
        let (Some(first), Some(second)) = (unsafe { key_data(first) }, unsafe { key_data(second) })
        else {
            return 0;
        };
        let curves = first.curve.is_some() && first.curve == second.curve;
        let points = !first.point.is_empty() && first.point == second.point;
        let keyed = ffi::OSSL_KEYMGMT_SELECT_PUBLIC_KEY | ffi::OSSL_KEYMGMT_SELECT_PRIVATE_KEY;
        let matched = (!selects(selection, ffi::OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) || curves)
            && (!selects(selection, keyed) || (curves && points));
        c_int::from(matched)
    })
}

/// The bytes of the parameter `name` of `params`, an octet string; none
/// where it is absent or of another type.
///
/// # Safety
///
/// `params` is null or an array of parameters ended by its empty one,
/// live for `'a`.
// SAFETY: OS-6: its `# Safety` says what the caller holds.
unsafe fn octets<'a>(params: *const ffi::OSSL_PARAM, name: &CStr) -> Option<&'a [u8]> {
    // SAFETY: OS-6: the caller's array; OS-7: a C string.
    let param = unsafe { ffi::OSSL_PARAM_locate_const(params, name.as_ptr()) };
    if param.is_null() {
        return None;
    }
    let mut value: *const c_void = ptr::null();
    let mut length = 0;
    let (value_at, length_at) = (&raw mut value, &raw mut length);
    // SAFETY: OS-6: the parameter is the array's, live for `'a`; OpenSSL
    // writes where its bytes are and their count, or answers 0.
    let read = unsafe { ffi::OSSL_PARAM_get_octet_string_ptr(param, value_at, length_at) };
    if read != 1 || (value.is_null() && length != 0) {
        return None;
    }
    if length == 0 {
        return Some(&[]);
    }
    // SAFETY: OS-6: the parameter's `length` bytes, which live as the
    // array does.
    Some(unsafe { std::slice::from_raw_parts(value.cast::<u8>(), length) })
}

/// The text of the parameter `name` of `params`, a UTF-8 string; none
/// where it is absent or of another type.
///
/// # Safety
///
/// As [`octets`].
// SAFETY: OS-6, OS-7: its `# Safety` says what the caller holds.
unsafe fn text<'a>(params: *const ffi::OSSL_PARAM, name: &CStr) -> Option<&'a [u8]> {
    // SAFETY: OS-6: the caller's array; OS-7: a C string.
    let param = unsafe { ffi::OSSL_PARAM_locate_const(params, name.as_ptr()) };
    if param.is_null() {
        return None;
    }
    let mut value: *const c_char = ptr::null();
    // SAFETY: OS-6: the parameter is the array's; OpenSSL writes where its
    // string is, or answers 0.
    let read = unsafe { ffi::OSSL_PARAM_get_utf8_string_ptr(param, &raw mut value) };
    if read != 1 || value.is_null() {
        return None;
    }
    // SAFETY: OS-7: a UTF-8 string parameter's value is a C string, which
    // lives as the array does (`OSSL_PARAM_get_utf8_string_ptr(3)`).
    Some(unsafe { CStr::from_ptr(value) }.to_bytes())
}

/// `OSSL_FUNC_keymgmt_import`: the parts `selection` names, read from
/// `params` -- the curve, the point, and for the private part the holder
/// the key's making handed in; a point of another form, or a private part
/// without a holder, is refused.
// SAFETY: OS-8: called by OpenSSL with a key `key_new` made, which no
// other call reaches while it is imported, and with `params` an array
// ended by its empty parameter.
unsafe extern "C" fn key_import(
    data: *mut c_void,
    selection: c_int,
    params: *const ffi::OSSL_PARAM,
) -> c_int {
    contained(0, || {
        // SAFETY: OS-8: the function's contract: the key's one reference
        // for the call.
        let Some(key) = (unsafe { data.cast::<KeyData>().as_mut() }) else {
            return 0;
        };
        let keyed = ffi::OSSL_KEYMGMT_SELECT_PUBLIC_KEY | ffi::OSSL_KEYMGMT_SELECT_PRIVATE_KEY;
        if !selects(
            selection,
            ffi::OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS | keyed,
        ) {
            return 0;
        }
        // SAFETY: OS-6: the function's contract.
        let Some(curve) = (unsafe { text(params, c"group") }).and_then(Curve::named) else {
            return 0;
        };
        key.curve = Some(curve);
        if !selects(selection, keyed) {
            return 1;
        }
        // SAFETY: OS-6: the function's contract.
        let Some(point) = (unsafe { octets(params, c"pub") }) else {
            return 0;
        };
        if point.len() != curve.point_length() || point.first() != Some(&0x04) {
            return 0;
        }
        key.point = point.to_vec();
        if !selects(selection, ffi::OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
            return 1;
        }
        // SAFETY: OS-6: the function's contract.
        let number = (unsafe { octets(params, HOLDER) })
            .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
            .map(u64::from_be_bytes);
        let Some(forward) = number.and_then(|number| handed().get(&number).cloned()) else {
            return 0;
        };
        key.forward = Some(forward);
        1
    })
}

/// A parameter's description, as a table of them names it: its name and
/// type, no value.
const fn described(name: &'static CStr, kind: u32) -> ffi::OSSL_PARAM {
    ffi::OSSL_PARAM {
        key: name.as_ptr(),
        data_type: kind,
        data: ptr::null_mut(),
        data_size: 0,
        return_size: 0,
    }
}

/// The end of a table of parameters.
const NO_PARAM: ffi::OSSL_PARAM = ffi::OSSL_PARAM {
    key: ptr::null(),
    data_type: 0,
    data: ptr::null_mut(),
    data_size: 0,
    return_size: 0,
};

/// The parameter types `OSSL_PARAM_*` as the table's field holds them.
const UTF8: u32 = ffi::OSSL_PARAM_UTF8_STRING as u32;
/// As [`UTF8`], an octet string.
const OCTETS: u32 = ffi::OSSL_PARAM_OCTET_STRING as u32;
/// As [`UTF8`], a signed integer.
const INTEGER: u32 = ffi::OSSL_PARAM_INTEGER as u32;

/// What an import reads: the curve, the point, the holder's number.
static IMPORTED: Table<ffi::OSSL_PARAM, 4> = Table([
    described(c"group", UTF8),
    described(c"pub", OCTETS),
    described(HOLDER, OCTETS),
    NO_PARAM,
]);

/// What a key answers of itself.
static GETTABLE: Table<ffi::OSSL_PARAM, 9> = Table([
    described(c"bits", INTEGER),
    described(c"security-bits", INTEGER),
    described(c"max-size", INTEGER),
    described(c"group", UTF8),
    described(c"pub", OCTETS),
    described(c"encoded-pub-key", OCTETS),
    described(c"point-format", UTF8),
    described(c"default-digest", UTF8),
    NO_PARAM,
]);

/// `OSSL_FUNC_keymgmt_import_types`: what an import reads.
// SAFETY: OS-8: called by OpenSSL; the answer is static.
unsafe extern "C" fn key_import_types(_selection: c_int) -> *const ffi::OSSL_PARAM {
    IMPORTED.0.as_ptr()
}

/// `OSSL_FUNC_keymgmt_gettable_params`: what a key answers.
// SAFETY: OS-8: called by OpenSSL; the answer is static.
unsafe extern "C" fn key_gettable_params(_context: *mut c_void) -> *const ffi::OSSL_PARAM {
    GETTABLE.0.as_ptr()
}

/// `OSSL_FUNC_keymgmt_get_params`: each parameter of `params` the key
/// answers, written; the others left as they are.
// SAFETY: OS-8: called by OpenSSL with a key `key_new` made, and `params`
// an array ended by its empty parameter, writable for the call.
unsafe extern "C" fn key_get_params(data: *mut c_void, params: *mut ffi::OSSL_PARAM) -> c_int {
    contained(0, || {
        // SAFETY: OS-8: the function's contract.
        let Some(key) = (unsafe { key_data(data) }) else {
            return 0;
        };
        let Some(curve) = key.curve else {
            return 0;
        };
        let largest = c_int::try_from(curve.largest_signature()).unwrap_or(c_int::MAX);
        let mut answered = true;
        // Each written where it is asked for; a parameter of another type
        // than OpenSSL's is answered 0, as OpenSSL's own providers do.
        // SAFETY: OS-6: the caller's array, writable during the call. OS-7:
        // `name` a C string.
        let located = |name: &CStr| unsafe { ffi::OSSL_PARAM_locate(params, name.as_ptr()) };
        let integer = |name: &CStr, value: c_int| {
            let param = located(name);
            // SAFETY: OS-6: the array's parameter, writable for the call.
            param.is_null() || unsafe { ffi::OSSL_PARAM_set_int(param, value) } == 1
        };
        let utf8 = |name: &CStr, value: &CStr| {
            let (param, text) = (located(name), value.as_ptr());
            // SAFETY: OS-6: writable for the call. OS-7: `value` a C string.
            param.is_null() || unsafe { ffi::OSSL_PARAM_set_utf8_string(param, text) } == 1
        };
        let octet = |name: &CStr, value: &[u8]| {
            let param = located(name);
            let (bytes, count) = (value.as_ptr().cast(), value.len());
            // SAFETY: OS-6: writable for the call; the bytes with their count.
            param.is_null() || unsafe { ffi::OSSL_PARAM_set_octet_string(param, bytes, count) } == 1
        };
        answered &= integer(c"bits", curve.bits());
        answered &= integer(c"security-bits", curve.security_bits());
        answered &= integer(c"max-size", largest);
        answered &= utf8(c"group", curve.word());
        answered &= utf8(c"point-format", c"uncompressed");
        answered &= utf8(c"default-digest", curve.digest().word());
        answered &= octet(c"pub", &key.point);
        answered &= octet(c"encoded-pub-key", &key.point);
        c_int::from(answered)
    })
}

/// `OSSL_FUNC_keymgmt_query_operation_name`: the signature a key of the
/// key management signs by, the provider's own; none for another
/// operation.
// SAFETY: OS-8: called by OpenSSL; the answer is a static C string.
unsafe extern "C" fn key_operation_name(operation: c_int) -> *const c_char {
    if operation == ffi::OSSL_OP_SIGNATURE {
        SIGNATURE_NAME.as_ptr()
    } else {
        ptr::null()
    }
}

/// `OSSL_FUNC_signature_newctx`: a signature's context, not begun.
// SAFETY: OS-8: called by OpenSSL, which frees the answer by
// `signing_free`.
unsafe extern "C" fn signing_new(_context: *mut c_void, _properties: *const c_char) -> *mut c_void {
    contained(ptr::null_mut(), || {
        Box::into_raw(Box::new(Signing { begun: None })).cast()
    })
}

/// `OSSL_FUNC_signature_freectx`: the context let go.
// SAFETY: OS-8: called by OpenSSL once for each pointer `signing_new` made.
unsafe extern "C" fn signing_free(context: *mut c_void) {
    contained((), || {
        if !context.is_null() {
            // SAFETY: OS-5: a pointer `signing_new` boxed, freed once, here.
            drop(unsafe { Box::from_raw(context.cast::<Signing>()) });
        }
    });
}

/// `OSSL_FUNC_signature_digest_sign_init`: the signature begun with the
/// key's holder and `digest`, where the key signs and its holder signs
/// with that digest; refused for a key without a holder and for no digest
/// or another.
// SAFETY: OS-8: called by OpenSSL with a context `signing_new` made, which
// no other call reaches meanwhile, and `key` a key of the key management.
unsafe extern "C" fn digest_sign_init(
    context: *mut c_void,
    digest: *const c_char,
    key: *mut c_void,
    _params: *const ffi::OSSL_PARAM,
) -> c_int {
    contained(0, || {
        // SAFETY: OS-8: the function's contract.
        let Some(signing) = (unsafe { context.cast::<Signing>().as_mut() }) else {
            return 0;
        };
        // SAFETY: OS-8: the function's contract.
        let Some(key) = (unsafe { key_data(key) }) else {
            return 0;
        };
        if digest.is_null() {
            return 0;
        }
        // SAFETY: OS-7: OpenSSL's name of the digest, a C string, read
        // during the call.
        let Some(digest) = Digest::named(unsafe { CStr::from_ptr(digest) }.to_bytes()) else {
            return 0;
        };
        let (Some(forward), Some(curve)) = (&key.forward, key.curve) else {
            return 0;
        };
        if !forward.signs_with(digest) {
            return 0;
        }
        signing.begun = Some((Arc::clone(forward), curve, digest));
        1
    })
}

/// `OSSL_FUNC_signature_digest_sign`: the longest signature's length,
/// where OpenSSL asks for it with no buffer; else the holder's signature of
/// the whole `content`, where it fits the buffer, and else nothing, its
/// reason queued on OpenSSL's errors.
// SAFETY: OS-8: called by OpenSSL with a context `digest_sign_init` began,
// `length` writable, and `signature` null or `size` writable bytes, and
// `content` its `content_length` bytes.
unsafe extern "C" fn digest_sign(
    signing: *mut c_void,
    signature: *mut u8,
    length: *mut usize,
    size: usize,
    signed: *const u8,
    signed_length: usize,
) -> c_int {
    contained(0, || {
        // SAFETY: OS-8: the function's contract.
        let begun = unsafe { signing.cast::<Signing>().as_ref() };
        let Some(Signing {
            begun: Some((forward, curve, digest)),
        }) = begun
        else {
            return 0;
        };
        if length.is_null() {
            return 0;
        }
        if signature.is_null() {
            // SAFETY: OS-8: OpenSSL's place, writable during the call.
            unsafe { *length = curve.largest_signature() };
            return 1;
        }
        let to_sign = if signed_length == 0 {
            &[][..]
        } else if signed.is_null() {
            return 0;
        } else {
            // SAFETY: OS-6: OpenSSL's `signed_length` bytes, read during
            // the call.
            unsafe { std::slice::from_raw_parts(signed, signed_length) }
        };
        match forward.sign(*digest, to_sign) {
            Ok(made) if made.len() <= size => {
                // SAFETY: OS-6: OpenSSL's buffer of `size` bytes, writable
                // during the call; the signature fits it.
                unsafe { ptr::copy_nonoverlapping(made.as_ptr(), signature, made.len()) };
                // SAFETY: OS-8: OpenSSL's place for the length, writable
                // during the call.
                unsafe { *length = made.len() };
                1
            }
            Ok(made) => {
                said(&format!(
                    "the holder's signature of {} bytes is longer than the {size} the key's curve \
                     allows",
                    made.len()
                ));
                0
            }
            Err(Unsigned::Said { why }) => {
                said(&why);
                0
            }
        }
    })
}

/// `ERR_new()`, `ERR_set_debug()` and `ERR_set_error()` (`openssl/err.h`):
/// `why` queued on this thread's errors, which the failed call's caller
/// reads, under the library of OpenSSL's users.
fn said(why: &str) {
    let text = std::ffi::CString::new(why.replace('\0', " ")).unwrap_or_default();
    // SAFETY: OS-1: the first of the three calls of `ERR_raise_data`'s
    // expansion (`openssl/err.h`), which takes nothing.
    unsafe { ffi::ERR_new() };
    // SAFETY: OS-7: two static C strings, which OpenSSL keeps pointers to,
    // as it keeps those of its own source files.
    unsafe { ffi::ERR_set_debug(c"forwarding".as_ptr(), 0, c"digest_sign".as_ptr()) };
    // SAFETY: OS-7: the format `%s` reads one C string, `text`, which
    // OpenSSL copies before the call returns.
    unsafe { ffi::ERR_set_error(ffi::ERR_LIB_USER, 1, c"%s".as_ptr(), text.as_ptr()) };
}

/// How an asynchronous job came back from its pause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Paused {
    /// The job is resumed: a descriptor may be readable, which the caller
    /// looks at again.
    Resumed,
    /// The job is resumed by a session that gives it up
    /// ([`abandoning`]): the caller ends its wait at once, failing.
    Abandoned,
}

/// The keys the descriptors of a pause are kept under in the job's wait
/// context, one a descriptor: addresses of this static, never read.
static WAIT_KEYS: [u8; 2] = [0; 2];

thread_local! {
    /// Whether the session that resumes a job on this thread gives it up.
    static ABANDONING: Cell<bool> = const { Cell::new(false) };
}

/// OpenSSL's asynchronous job the caller runs in, on this thread alone:
/// a session's step that a forwarded key's signature runs in
/// ([`crate::ssl::SslMode::ASYNC`]).
#[derive(Debug)]
pub struct Job {
    /// The job, which runs while this frame does.
    job: ptr::NonNull<ffi::ASYNC_JOB>,
}

impl Job {
    /// `ASYNC_get_current_job()` (`openssl/async.h`): the job the caller
    /// runs in, where it runs in one.
    #[doc(alias = "ASYNC_get_current_job")]
    #[must_use]
    pub fn current() -> Option<Self> {
        // SAFETY: OS-1: the call takes nothing and only reads this thread's
        // state.
        let job = unsafe { ffi::ASYNC_get_current_job() };
        ptr::NonNull::new(job).map(|job| Self { job })
    }

    /// `ASYNC_get_wait_ctx()`, `ASYNC_WAIT_CTX_set_wait_fd()`,
    /// `ASYNC_pause_job()` and `ASYNC_WAIT_CTX_clear_fd()`
    /// (`openssl/async.h`): the job paused until the session's caller resumes
    /// it -- told to wait for `descriptors`, one or two, by the session's
    /// `SSL_ERROR_WANT_ASYNC` and its asynchronous descriptors -- and the
    /// descriptors cleared from its wait context again, whether it paused or
    /// not.
    ///
    /// # Errors
    ///
    /// [`Refusal::TooLong`] for no descriptor or more than two, as a pause on
    /// none would never be resumed; OpenSSL's, where it would not keep a
    /// descriptor or pause the job.
    #[doc(alias = "ASYNC_pause_job")]
    #[doc(alias = "ASYNC_WAIT_CTX_set_wait_fd")]
    pub fn pause_until_readable(
        &self,
        descriptors: &[BorrowedFd<'_>],
    ) -> Result<Paused, ErrorStack> {
        if descriptors.is_empty() || descriptors.len() > WAIT_KEYS.len() {
            return Err(ErrorStack::refused(Refusal::TooLong(
                "a pause on no descriptor or on more than two",
            )));
        }
        // SAFETY: OS-3: the job runs, so it is live. OS-4: checked for null; the
        // wait context is the job's, borrowed while it runs.
        let wait = cvt_p(unsafe { ffi::ASYNC_get_wait_ctx(self.job.as_ptr()) })?;
        let keys = descriptors.iter().zip(&WAIT_KEYS);
        let set = keys.clone().try_for_each(|(descriptor, key)| {
            let (key, descriptor) = (ptr::from_ref(key).cast(), descriptor.as_raw_fd());
            // SAFETY: OS-3: the wait context is live while the job is. The
            // key is a static address, the descriptor one the caller holds
            // open for the pause; no custom data and no cleanup, so OpenSSL
            // frees nothing of ours.
            let kept = unsafe {
                ffi::ASYNC_WAIT_CTX_set_wait_fd(wait, key, descriptor, ptr::null_mut(), None)
            };
            cvt(kept).map(drop)
        });
        // SAFETY: OS-1: a job runs on this thread, which is the call's one
        // precondition (`ASYNC_pause_job(3)`); what this frame holds stays on
        // the job's stack until it is resumed.
        let paused = set.and_then(|()| cvt(unsafe { ffi::ASYNC_pause_job() }));
        for (_, key) in keys {
            // SAFETY: OS-3: the wait context is the job's, live again once it
            // is resumed; a key not set is answered 0 and changes nothing.
            unsafe { ffi::ASYNC_WAIT_CTX_clear_fd(wait, ptr::from_ref(key).cast()) };
        }
        paused?;
        Ok(if ABANDONING.get() {
            Paused::Abandoned
        } else {
            Paused::Resumed
        })
    }
}

/// The flag [`abandoning`] set, restored to what it was however its call
/// ends.
struct Restored(bool);

impl Drop for Restored {
    fn drop(&mut self) {
        ABANDONING.set(self.0);
    }
}

/// `call` -- a step of a session whose job waits on a holder -- made with
/// the job told that the session gives it up ([`Paused::Abandoned`]), so
/// that the job ends at once and the session can be let go without a job
/// left paused.
pub fn abandoning<T>(call: impl FnOnce() -> T) -> T {
    let _restored = Restored(ABANDONING.replace(true));
    call()
}

/// The bytes of the stack an asynchronous job runs on. OpenSSL's own are
/// 32 KiB without a guard page (`crypto/async/arch/async_posix.c`,
/// `STACKSIZE`) -- too few for a holder's Rust, its formatting and socket
/// calls and a panic's unwinding, and overrun without a fault -- so the
/// process's are this module's: a mebibyte each, zeroed as it is made
/// (`stack_alloc` says what that costs). A holder's call runs on one, and
/// a signature through atomos's holders reaches less than half of it
/// ([`deepest_job_stack`]).
pub const JOB_STACK: usize = 1 << 20;

/// A job's stack: of [`JOB_STACK`] bytes, aligned as a `u128` is, to the
/// 16 bytes the ABIs of x86-64 and of 64-bit ARM align a stack to.
type Stack = [u128; JOB_STACK / 16];

/// The stacks [`stack_alloc`] made that [`stack_free`] has not let go:
/// each one's thread -- whose jobs alone run on it (OS-13) -- and its
/// lowest address, its provenance exposed.
static STACKS_MADE: Mutex<Vec<(ThreadId, usize)>> = Mutex::new(Vec::new());

/// [`STACKS_MADE`], however a thread that held it ended.
fn stacks_made() -> std::sync::MutexGuard<'static, Vec<(ThreadId, usize)>> {
    STACKS_MADE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `ASYNC_stack_alloc_fn` (`openssl/async.h`): a job's stack of
/// [`JOB_STACK`] bytes, zeroed -- so that how deep its calls reached can be
/// read ([`deepest_job_stack`]) --, its size written to `size`; null where
/// it could not be made. What the clearing costs depends on where the
/// allocator takes the block from: a fresh mapping's pages are zero
/// already, so nothing is written and the system backs the pages a job
/// touches alone; a block the allocator reuses from its heap -- glibc
/// serves one so once a freed mapped block has raised its threshold above
/// a mebibyte -- is cleared whole, every page of it then resident. Either
/// way it is paid once for each stack, not for each job: OpenSSL keeps a
/// thread's ended jobs, with their stacks, for its next
/// (`crypto/async/async.c`, `async_get_pool_job`, `async_release_job`).
// SAFETY: OS-8: called by OpenSSL with `size` writable for the call, on the
// thread whose job will run on the stack; it frees the answer by
// `stack_free`.
unsafe extern "C" fn stack_alloc(size: *mut usize) -> *mut c_void {
    // SAFETY: OS-5: a layout of a nonzero size; the stack is freed once,
    // by `stack_free`, with the same layout.
    let stack = unsafe { std::alloc::alloc_zeroed(std::alloc::Layout::new::<Stack>()) };
    let made = ptr::NonNull::new(stack).map(|made| made.as_ptr().expose_provenance());
    stacks_made().extend(made.map(|lowest| (std::thread::current().id(), lowest)));
    // SAFETY: OS-8: OpenSSL's place for the size, writable during the call.
    unsafe { *size = JOB_STACK };
    stack.cast()
}

/// `ASYNC_stack_free_fn` (`openssl/async.h`): a stack `stack_alloc` made,
/// let go; nothing for null.
// SAFETY: OS-8: called by OpenSSL once for each stack `stack_alloc` made,
// or with null.
unsafe extern "C" fn stack_free(stack: *mut c_void) {
    if !stack.is_null() {
        stacks_made().retain(|&(_, lowest)| lowest != stack.addr());
        // SAFETY: OS-5: a stack `stack_alloc` made with this layout, freed
        // once, here.
        unsafe { std::alloc::dealloc(stack.cast(), std::alloc::Layout::new::<Stack>()) };
    }
}

/// How many bytes of its [`JOB_STACK`] the deepest call of an asynchronous
/// job made on this thread has reached so far: of each such stack, from
/// its lowest address up to the first word a call wrote, zeroed as it was
/// made; 0 where no job ran on this thread. `None` inside a job, whose
/// stack is in use: the measure is read between a session's steps.
#[must_use]
pub fn deepest_job_stack() -> Option<usize> {
    if Job::current().is_some() {
        return None;
    }
    let thread = std::thread::current().id();
    let made = stacks_made();
    let deepest = made
        .iter()
        .filter(|&&(on, _)| on == thread)
        .map(|&(_, lowest)| reached(lowest))
        .max();
    Some(deepest.unwrap_or(0))
}

/// The bytes of the stack at `lowest` its calls have written, from its
/// top down to the deepest.
fn reached(lowest: usize) -> usize {
    let words = ptr::with_exposed_provenance::<u128>(lowest);
    let untouched = (0..JOB_STACK / 16)
        .take_while(|&word| {
            // SAFETY: OS-5: a word of a stack `stack_alloc` made, freed once,
            // by `stack_free`, which unlists it first under the lock held
            // here. OS-13: the stack is this thread's, and no job of this
            // thread runs during the read, so nothing writes it meanwhile.
            unsafe { ptr::read_volatile(words.wrapping_add(word)) == 0 }
        })
        .count();
    JOB_STACK - untouched * 16
}

/// What a session in asynchronous mode is refused with where OpenSSL made
/// a job's stack before this module's were set.
const LATE: &str = "an asynchronous session after OpenSSL made a job's stack of its own size";

/// The refusal of a session in asynchronous mode where OpenSSL made a
/// job's stack before this module's were set, which OpenSSL answers 0 for
/// without a word of its own.
fn late(unsaid: ErrorStack) -> ErrorStack {
    drop(unsaid);
    ErrorStack::refused(Refusal::Unsupported(LATE))
}

/// `ASYNC_set_mem_functions()` (`openssl/async.h`): the process's jobs'
/// stacks made [`JOB_STACK`] bytes, once, before OpenSSL makes the first --
/// which a session in asynchronous mode is made only after
/// (`crate::ssl::SslContextBuilder::set_asynchronous`).
///
/// # Errors
///
/// [`Refusal::Unsupported`] where OpenSSL made a stack already, of its own
/// size, and keeps its own functions.
pub(crate) fn job_stacks() -> Result<(), ErrorStack> {
    static STACKS: OnceLock<()> = OnceLock::new();
    crate::raw::kept(&STACKS, || {
        crate::init();
        // SAFETY: OS-2: initialised above. OS-8: both of the types `async.h`
        // declares; a stack `stack_alloc` made is freed by `stack_free` alone.
        cvt(unsafe { ffi::ASYNC_set_mem_functions(Some(stack_alloc), Some(stack_free)) })
            .map(drop)
            .map_err(late)
    })
    .copied()
}

#[cfg(test)]
mod tests;
