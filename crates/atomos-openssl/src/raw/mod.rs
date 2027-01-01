// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/lib.rs`; the preconditions OS-1 to OS-12 and the
//! version gate.
//!
//! OpenSSL's C interface and the safe layer over it: the only module of
//! atomos that may say `unsafe` for OpenSSL.
//!
//! Its files are rust-openssl's modules, trimmed to OpenSSL 3.5 and to what
//! atomos calls, over three of atomos's own:
//!
//! - `ffi`: the declarations of the functions, types and constants the
//!   safe layer calls, generated once by bindgen from Debian's OpenSSL 3.5
//!   headers, from the list in `bindings.list` and nothing else;
//! - `header_macros`: what OpenSSL's headers define as a macro or a
//!   `static inline` function, which bindgen cannot declare -- a control
//!   call under the name of what it controls (`SSL_CTX_set_min_proto_version`
//!   is `SSL_CTX_ctrl` with `SSL_CTRL_SET_MIN_PROTO_VERSION`), a function's
//!   name from before 3.0 (`EVP_PKEY_id` is `EVP_PKEY_get_id`), an option bit
//!   (`SSL_OP_NO_SSLv3` is `SSL_OP_BIT(25)`), an error code's parts
//!   (`ERR_GET_LIB`) -- written from the headers, not taken from
//!   `openssl-sys`;
//! - `foreign`: an OpenSSL object as an owning type and its borrowed form.
//!
//! `sys` is the two declarations together, the name each module calls
//! OpenSSL by (`use crate::raw::sys as ffi`); a stack's typed functions
//! (`sk_X509_num`) are `static inline` in the headers and called by their
//! untyped ones (`OPENSSL_sk_num`) in `stack`.
//!
//! OpenSSL 3.5.10 or newer is required -- the 3.5 series, as far as the
//! fixes atomos's own calls need (`libcrypto::MINIMUM_VERSION`) -- and
//! refused otherwise twice: by the dynamic loader, which will not start a
//! program against a libcrypto that lacks the symbol version
//! `OPENSSL_3.5.0` (the program needs one function of that version,
//! `VERSION_GATE`), and by `init_crypto`, which [`init`] calls first, which
//! checks the version the library reports, its patch release too, before
//! anything else is called.
//!
//! # Preconditions
//!
//! The `unsafe` code of this module relies on these preconditions, named
//! once here so that each `SAFETY:` comment says which it rests on and why
//! it holds at that line.
//!
//! - **OS-1** The declarations are OpenSSL's: `ffi` is bindgen's translation
//!   of OpenSSL 3.5's headers, `header_macros` transcribes the headers'
//!   macros, and the library linked is 3.5 or newer, whose ABI OpenSSL keeps
//!   within a major version -- held at load by `VERSION_GATE` and at the
//!   start by `init`.
//! - **OS-2** OpenSSL is initialised before an object is made: every
//!   constructor calls `init` first, which runs `OPENSSL_init_ssl` once for
//!   the process, under a `Once`, after the version check of OS-1; the
//!   digests fetched once (`md`, `sha`), which reach libcrypto alone, call
//!   its first half, `init_crypto` (`OPENSSL_init_crypto`, after the same
//!   check), so that a program that only digests links no libssl. (OpenSSL
//!   3 would initialise itself on a first call too; `init` comes first so
//!   that nothing reaches a library the check refuses.)
//! - **OS-3** A pointer handed to OpenSSL is that of a live object: it is
//!   held by the owning type that wraps it (`X509`) or by a borrowed form
//!   (`&X509Ref`) whose lifetime covers the call, and a `&mut` borrowed form
//!   is the only reference to the object for the call.
//! - **OS-4** A pointer OpenSSL returns is checked for null (`cvt_p`) before
//!   it is wrapped; it is wrapped by the owning type only where the call
//!   hands its reference over (`new`, `get1`, `dup`), and otherwise as a
//!   borrowed form whose lifetime is that of the object it was read from
//!   (`get0`).
//! - **OS-5** An owner frees its object exactly once, when it is dropped, by
//!   the free function of its type; a second owner is made only after
//!   OpenSSL's reference count was taken (`up_ref`) or the object copied, and
//!   where a call takes the reference over (`set0`, `add0`, `push`), the
//!   Rust owner is forgotten (`mem::forget`) after the call succeeded.
//! - **OS-6** A buffer OpenSSL writes is passed with its length -- or a
//!   length OpenSSL was first asked for (`out = None`) -- and what OpenSSL
//!   reports it wrote is at most that; a buffer it reads is a slice with its
//!   length, converted to the C type only where it fits (`LenType`,
//!   `try_into`).
//! - **OS-7** A string handed to OpenSSL is a `CStr` or `CString`, ending in
//!   its only NUL; a string OpenSSL returns is read as a `CStr` only where it
//!   documents the NUL, and copied before the object that holds it can go.
//! - **OS-8** A callback handed to OpenSSL is an `extern "C"` function of
//!   the type its header declares, and the Rust state it reaches through
//!   OpenSSL's pointer outlives every call OpenSSL can make of it: kept in
//!   the object's `ex_data` or data slot for as long as the object lives, or
//!   on the stack of the one call that hands it over (a passphrase's
//!   callback). A panic in it never unwinds into OpenSSL: it is caught
//!   (`catch_unwind`) and resumed once OpenSSL has returned, or, where
//!   nothing could carry it back, it aborts the process at the `extern "C"`
//!   boundary.
//! - **OS-9** A type is `Send` and `Sync` as OpenSSL's threading rules
//!   (openssl-threads(7)) allow: an object may be used from any thread and
//!   read from several at once; one that is changed is reached through
//!   `&mut`.
//! - **OS-10** A field an object's ASN.1 template declares required (not
//!   `OPTIONAL`) is present in every object OpenSSL made, by its `new`,
//!   which allocates each required field, or by `d2i`, which refuses an
//!   encoding without one; so its `get0` or `getm` accessor
//!   (`X509_get_subject_name`, `X509_get_issuer_name`,
//!   `X509_getm_notBefore` and `X509_getm_notAfter`,
//!   `X509_get_serialNumber`, `X509_get0_signature`'s algorithm,
//!   `X509_ALGOR_get0`'s object) answers a pointer that is not null,
//!   borrowed for the object's lifetime.
//! - **OS-11** A key's type parameter says what it holds: a key is typed
//!   `Private` only by a function that made or read its private part, and
//!   `Public` only by one that made or read its public part, so a key whose
//!   parameter implements `HasPrivate`, `HasPublic` or `HasParams` holds
//!   that part, and a function that reads a part (signing, writing a PKCS 8
//!   structure) is a method only of a key whose parameter says it holds
//!   it.
//! - **OS-12** A computation OpenSSL runs on threads of its own pool ends
//!   them within the call that started them: Argon2's lanes, the pool's one
//!   user in OpenSSL 3.5, are computed by threads started for each slice of
//!   each pass and joined before the next, and on a failure every thread
//!   started has finished its work before the derivation returns
//!   (`providers/implementations/kdfs/argon2.c`, `fill_mem_blocks_mt`).
//!   It rests on a join that does not fail: a join waits for its thread's
//!   work to finish before anything else (`crypto/thread/arch.c`,
//!   `ossl_crypto_thread_native_join`), and then fails only where
//!   `pthread_join` does, which it does not for a joinable thread not yet
//!   joined, joined from another (`pthread_join(3)`: `EDEADLK`, `EINVAL`,
//!   `ESRCH`); were one to fail, 3.5.0 to 3.5.9 would leave the slice's
//!   later threads unjoined, and 3.5.10 still joins every one. On that
//!   ground it holds in every release from 3.5.0 for the lanes a thread
//!   each, where no thread's slot is reused within a slice; it does not
//!   hold for fewer threads than lanes before 3.5.10, whose slots are
//!   reused after their handles are freed, so a failed start joins freed
//!   handles: `kdf::Threads` offers one thread or one a lane only.
//!   They read and write only the memory the KDF holds for the call, and
//!   the calling thread writes its output after the last join, so nothing
//!   lent to `EVP_KDF_derive` is reached once it has returned.
//! - **OS-13** A provider's function OpenSSL calls runs on the thread
//!   that made the call into OpenSSL it serves: libcrypto dispatches to
//!   the provider of an operation's object synchronously
//!   (`crypto/evp/m_sigver.c`, `crypto/evp/keymgmt_meth.c`), and an
//!   asynchronous job of libssl's runs on the thread that started or
//!   resumed it, on a stack of its own (`crypto/async/async.c`,
//!   `ASYNC_start_job`), until it pauses or ends -- so what such a function
//!   keeps for its caller in a thread-local slot is read again by the
//!   caller on its thread once the call has returned. A paused job is
//!   resumed on the thread it started on alone, as it ends on that
//!   thread's stack (`async_start_func`): a session refuses a step on
//!   another (`ssl::Error::Moved`), and let go there leaves its job paused.
//!   The jobs' stacks are this crate's, of a mebibyte, set before OpenSSL
//!   makes the first (`forwarding::job_stacks`), as OpenSSL's own 32 KiB
//!   have no guard page. The provider's tables are static and read alone,
//!   and the keys and contexts it makes are freed once, by the free
//!   function of their table, which OpenSSL calls once for each it was
//!   handed (`forwarding`).
//! - **OS-14** A descriptor a forwarded key's wait registers on its
//!   asynchronous job (`ASYNC_WAIT_CTX_set_wait_fd`) stays open while the
//!   job is paused: the frame that registered it owns it, on the job's
//!   stack, and clears it from the job's wait context once the job is
//!   resumed, before it lets it go (`forwarding::Job::pause_until_readable`'s
//!   caller); a session resumes its job only through a call that borrows it
//!   mutably.

// The one place this crate lifts the lint, and the reason §3 names this module.
#![expect(
    clippy::allow_attributes_without_reason,
    reason = "the one `allow(unsafe_code)` of CONTRIBUTING section 3 in this crate, worded as it words it and as its CI stage counts it"
)]
#![allow(unsafe_code)] // §3, decision 0261: the calls into OpenSSL's libssl and libcrypto, and nothing beyond them.

pub(crate) mod foreign;
mod macros;
pub(crate) mod util;

#[expect(
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    unreachable_pub,
    missing_debug_implementations,
    clippy::pedantic,
    clippy::upper_case_acronyms,
    reason = "bindgen's declarations, generated, under OpenSSL's own names and in its own \
              style; the module is the crate's alone"
)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the declarations bindings.list holds for the crate's tests alone, which the \
                  library does not call"
    )
)]
pub(crate) mod ffi;
/// The binding's subject `provider` (decision 0422 section 3.8): a provider
/// of atomos's own and the asynchronous jobs its signatures pause, generated
/// from `bindings/provider.list` beside `ffi`, whose declarations it takes in.
#[expect(
    non_camel_case_types,
    unreachable_pub,
    reason = "bindgen's declarations, generated, under OpenSSL's own names and in its own \
              style; the module is the crate's alone"
)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the declarations bindings/provider.list holds for the crate's tests alone, \
                  which the library does not call"
    )
)]
pub(crate) mod ffi_provider;
mod header_macros;
/// The header probe of what `header_macros` writes by hand (decision 0422
/// section 7.2), generated from `probe.list` by `cargo xtask build binding`.
mod probe;

/// OpenSSL's C interface as the safe layer calls it: the generated
/// declarations and the header macros written by hand.
pub(crate) mod sys {
    pub(crate) use super::ffi::*;
    pub(crate) use super::ffi_provider::*;
    pub(crate) use super::header_macros::*;
    pub(crate) use super::init;
}

pub mod asn1;
pub mod base64;
pub(crate) mod bio;
pub mod bn;
pub mod cipher;
pub mod cipher_ctx;
pub mod ct;
pub mod derive;
pub mod ec;
pub mod ecdsa;
pub mod error;
pub mod ex_data;
pub mod forwarding;
pub mod hash;
pub mod kdf;
pub mod mac;
pub mod md;
pub mod memcmp;
pub mod nid;
pub(crate) mod ossl_param;
pub mod pdf;
pub mod pem;
pub mod pkcs5;
pub mod pkey;
pub mod pkey_ctx;
pub mod quic;
pub mod rand;
pub mod rsa;
pub mod secret_service;
pub mod sha;
pub mod sign;
pub mod ssl;
pub mod stack;
pub mod string;
pub mod symm;
pub mod thread;
pub mod tpm_credential;
pub mod x509;

use std::sync::Once;

#[cfg(test)]
use self::libcrypto::{CRYPTO, MINIMUM_VERSION, supported};

pub(crate) use self::libcrypto::{init_crypto, kept};

/// What reaches libcrypto alone -- the version check, libcrypto's
/// initialisation and the slots of what is fetched once -- apart from
/// [`init`]'s call into libssl. A program that only digests links no libssl
/// because nothing it runs calls [`init`]: the linker rustc links with
/// (LLD 23) takes the object that holds `init`'s call into such a program
/// all the same, and counts no library as needed for a reference in code it then
/// drops as unused -- measured 2026-12-28 (block opensslstandard):
/// `init_crypto` defined beside `init` links no libssl into
/// `tests/digests_alone.rs`'s program, `atomos-pools` or `atomos-login`,
/// and a digest's fetch that calls `init` does, which that test fails on.
/// Why the first form of this split, `init_crypto` beside `init`, linked
/// libssl into `atomos-pools`' and `atomos-login`'s test builds earlier in
/// that block is not proven: the same form, measured again, does not.
mod libcrypto {
    use std::sync::{Once, OnceLock};

    use super::ffi;

    /// What `slot` keeps, fetched by `fetch` into it where it holds nothing
    /// yet: the one way the crate fetches an algorithm once for the program
    /// (a digest, a cipher, a KDF; ossl-guide-libcrypto-introduction(7),
    /// "Performance"). A slot that holds its value fetches no more, and
    /// answers that value for the program; a fetch refused leaves it as it
    /// was, to be tried again at the next call. Of two threads that fetch
    /// at once the first's is kept, and the other's dropped: its owner's
    /// drop gives its reference back (OS-5).
    ///
    /// # Errors
    ///
    /// What `fetch` refuses with.
    pub(crate) fn kept<T, E>(
        slot: &'static OnceLock<T>,
        fetch: impl FnOnce() -> Result<T, E>,
    ) -> Result<&'static T, E> {
        if let Some(kept) = slot.get() {
            return Ok(kept);
        }
        let fetched = fetch()?;
        Ok(slot.get_or_init(|| fetched))
    }

    /// The oldest OpenSSL this crate runs against, as `OpenSSL_version_num`
    /// reports it (`0xMNN00PP0`): 3.5.10, the newest release of the 3.5 series
    /// with a fix for a defect a call of atomos meets -- today, or through the
    /// binding's interface, which a caller may use as its documentation allows.
    /// The fixes, each with the upstream release that made it (OpenSSL's own
    /// release notes, `NEWS.md` and `CHANGES.md` of 3.5.10); decision 0261's
    /// amendment of 2026-12-26 holds the same table, with the defects of the
    /// series it names and no call of atomos meets:
    ///
    /// | Fixed in | Defect | Where a call of atomos meets it |
    /// |---|---|---|
    /// | 3.5.5 | CVE-2025-66199: a TLS 1.3 `CompressedCertificate` allocates up to 22 MiB before its size is checked | today: every TLS endpoint over a libssl built with zlib or zstd (Debian's; the OpenSSL recipe builds `no-comp`) |
    /// | 3.5.7 | CVE-2026-7383: a heap overflow in the multibyte string conversion (`ASN1_mbstring_ncopy`) | today: a foreign certificate's names read (`ASN1_STRING_to_UTF8`), a name written (`X509_NAME_add_entry_by_NID`) |
    /// | 3.5.7 | CVE-2026-34180: a heap over-read of a DER element longer than 2 GiB | today: every DER reader of a foreign certificate or key |
    /// | 3.5.7 | CVE-2026-45446: the tag of an empty message in AES-GCM-SIV and AES-SIV, forgeable with any associated data | today: the vault's seal over nothing (Q-100); NTS's request, which seals no plaintext |
    /// | 3.5.9 | (no CVE) `EVP_DecryptFinal` answers a stale success for AES-SIV after an earlier message opened on the same context | through the binding: a `CipherCtx` kept across messages (NTS makes one a message today) |
    /// | 3.5.10 | CVE-2026-88823: AES-GCM-SIV takes a piece of associated data of no length as a reset of the pieces before it | through the binding: `CipherCtx`'s associated data in pieces (the seal gives its own in one) |
    /// | 3.5.10 | CVE-2026-95692: AES-GCM-SIV reads past an IV shorter than its nonce and cuts a longer one | nowhere: `CipherCtx` refuses an IV of another length before OpenSSL reads one |
    /// | 3.5.10 | CVE-2026-120666: AES-SIV leaves associated data given after the plaintext out of its tag | nowhere: `CipherCtx` refuses associated data after the data |
    ///
    /// The floor is raised in the commit that learns of a fix atomos's calls
    /// need: the `deps` stage's reading of a new OpenSSL release (`ci/adopted`
    /// and the OpenSSL recipe's watch), or a row added here and there. A
    /// distribution's backport that keeps an older version number is refused
    /// on purpose: the number is all a program can read of a library. atomos's
    /// images carry atomos's own OpenSSL, at the floor by its recipe, from stage
    /// B5 of decision 0300 on, and its program on other systems from the
    /// archive of D-20261225-0919 on. Until then both take Debian 13's libssl
    /// (`libssl3t64`, 3.5.10 from trixie-security): the release package
    /// depends on it at the floor (`crates/atomos-cli/Cargo.toml`, whose
    /// version a test here holds to this one); a project's lock that pins it
    /// below the floor is not refused yet, and roadmap M4.224 refuses it before
    /// the build.
    pub(crate) const MINIMUM_VERSION: u64 = 0x3050_00a0;

    /// Whether a version `OpenSSL_version_num` reports is one this crate runs
    /// against: [`MINIMUM_VERSION`] or newer.
    pub(crate) const fn supported(version: u64) -> bool {
        version >= MINIMUM_VERSION
    }

    /// One function libcrypto exports only from 3.5.0 on, under the symbol
    /// version `OPENSSL_3.5.0`: `X509_VERIFY_PARAM_get_purpose`, a read of a
    /// verification's parameters, which this crate uses, with no effect of its
    /// own. Its address, held here and read by [`init_crypto`], makes every program
    /// that reaches OpenSSL -- every one calls `init` or `init_crypto` first -- need that
    /// version, so that the dynamic loader refuses to start it against an
    /// older libcrypto (it reports the version `OPENSSL_3.5.0` not found)
    /// instead of a call failing later. It is no `#[used]` static: one would
    /// be linked into every program that links the crate, and make libcrypto
    /// a library of one that reaches no OpenSSL at all (`atomos-login`, whose
    /// test holds what it links). The gate stays at `OPENSSL_3.5.0` though
    /// the floor is a later patch release: a symbol version names the release
    /// that added the symbol, never a patch release, and every 3.5 release
    /// exports the same ones; the patch release is [`init_crypto`]'s to check.
    // SAFETY: OS-1: the address is only held, so that the loader needs the
    // symbol's version; it is never called.
    pub(crate) static VERSION_GATE: unsafe extern "C" fn(
        *const ffi::X509_VERIFY_PARAM,
    ) -> core::ffi::c_int = ffi::X509_VERIFY_PARAM_get_purpose;

    /// Whether [`init_crypto`] has run in this process: it runs its work once,
    /// under this.
    pub(crate) static CRYPTO: Once = Once::new();

    /// `OpenSSL_version_num()` and `OPENSSL_init_crypto()` (`openssl/crypto.h`):
    /// initialises libcrypto once for the process, after checking that the
    /// library is 3.5.10 or newer: the first half of [`init`](super::init), and all a digest
    /// fetched once needs (`md`, `sha`), so that a program that only digests
    /// reaches -- and links -- no libssl. Calling it again does nothing.
    ///
    /// # Panics
    ///
    /// If the library linked reports a version older than 3.5.10, the oldest
    /// with the fixes atomos's calls need, or OpenSSL cannot initialise itself;
    /// neither can be worked around by a caller.
    pub(crate) fn init_crypto() {
        CRYPTO.call_once(|| {
            std::hint::black_box(VERSION_GATE);
            // SAFETY: OS-1: `OpenSSL_version_num` takes nothing and reads a
            // constant of the library, which it may do before the library is
            // initialised: the one call made before OS-2 holds.
            let version = unsafe { ffi::OpenSSL_version_num() };
            assert!(
                supported(version),
                "OpenSSL {version:#x} is older than 3.5.10, the oldest atomos runs against: the \
                 first release of the 3.5 series with every fix atomos's own calls need (decision \
                 0261, amended 2026-12-26)"
            );
            // No handler at exit: a thread of the program may still use OpenSSL
            // while the process ends, and the kernel frees what it holds.
            let options = ffi::OPENSSL_INIT_NO_ATEXIT as u64;
            // SAFETY: OS-1, OS-2: the library is 3.5.10 or newer (checked above),
            // and this is the one call, under `CRYPTO`; a null settings pointer
            // asks for the defaults and is read as such.
            let initialised = unsafe { ffi::OPENSSL_init_crypto(options, std::ptr::null()) };
            assert_eq!(initialised, 1, "OpenSSL could not initialise itself");
        });
    }
}

/// Whether [`init`] has run in this process: it runs its work once, under
/// this.
static INIT: Once = Once::new();

/// `OPENSSL_init_ssl()` (`openssl/ssl.h`), after `init_crypto`: initialises
/// OpenSSL once for the process: checks that the library is 3.5.10 or newer
/// and loads libssl's error strings. Every constructor that reaches OpenSSL
/// calls it first; calling it again does nothing.
///
/// # Panics
///
/// If the library linked reports a version older than 3.5.10, the oldest
/// with the fixes atomos's calls need, or OpenSSL cannot initialise itself;
/// neither can be worked around by a caller.
#[doc(alias = "OpenSSL_version_num")]
#[doc(alias = "OPENSSL_init_crypto")]
#[doc(alias = "OPENSSL_init_ssl")]
pub fn init() {
    INIT.call_once(|| {
        init_crypto();
        // No handler at exit, as for `init_crypto`.
        let options = (ffi::OPENSSL_INIT_LOAD_SSL_STRINGS | ffi::OPENSSL_INIT_NO_ATEXIT) as u64;
        // SAFETY: OS-1, OS-2: the library is 3.5.10 or newer (checked by
        // `init_crypto` above), and this is the one call, under `INIT`; a
        // null settings pointer asks for the defaults and is read as such.
        let initialised = unsafe { ffi::OPENSSL_init_ssl(options, std::ptr::null()) };
        assert_eq!(initialised, 1, "OpenSSL could not initialise itself");
    });
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::BTreeSet;
    use std::sync::{Once, OnceLock};

    use super::{
        CRYPTO, INIT, MINIMUM_VERSION, bio, cipher, cipher_ctx, error, ffi, hash, init, kept, md,
        rand, sha, supported,
    };

    /// Each of the binding's lists and the file generated from it:
    /// `bindings.list` and `ffi.rs`, and its subject `provider`'s
    /// (decision 0422 section 3.8).
    const LISTS: [(&str, &str, &str, &str); 2] = [
        (
            "bindings.list",
            include_str!("../../bindings.list"),
            "ffi.rs",
            include_str!("ffi.rs"),
        ),
        (
            "bindings/provider.list",
            include_str!("../../bindings/provider.list"),
            "ffi_provider.rs",
            include_str!("ffi_provider.rs"),
        ),
    ];

    /// The symbols `list` names, without its comments.
    fn named(list: &'static str) -> BTreeSet<&'static str> {
        list.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect()
    }

    /// The symbols every list of the binding names.
    fn listed() -> BTreeSet<&'static str> {
        LISTS
            .iter()
            .flat_map(|(_, list, _, _)| named(list))
            .collect()
    }

    /// The items `file` declares, read from its text as bindgen writes
    /// them: `pub fn`, `pub type`, `pub struct`, `pub union`, `pub const`,
    /// `pub static`, one per line.
    fn declared(file: &'static str) -> BTreeSet<&'static str> {
        file.lines()
            .filter_map(|line| {
                let rest = line.trim_start().strip_prefix("pub ")?;
                let rest = [
                    "fn ",
                    "type ",
                    "struct ",
                    "union ",
                    "const ",
                    "static mut ",
                    "static ",
                ]
                .iter()
                .find_map(|keyword| rest.strip_prefix(keyword))?;
                let end = rest
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(rest.len());
                Some(&rest[..end])
            })
            .collect()
    }

    /// Verifies: OS-1. Technique: exhaustive. Oracle: specification --
    /// each file declares exactly its own list's symbols.
    #[test]
    fn every_listed_symbol_is_declared_and_nothing_else() {
        for (list_name, list, file_name, file) in LISTS {
            let (listed, declared) = (named(list), declared(file));
            let missing: Vec<_> = listed.difference(&declared).collect();
            let extra: Vec<_> = declared.difference(&listed).collect();
            assert!(
                missing.is_empty(),
                "listed in {list_name}, not declared in {file_name}: {missing:?}"
            );
            assert!(
                extra.is_empty(),
                "declared in {file_name}, not listed in {list_name}: {extra:?}"
            );
        }
    }

    /// What a symbol of an algorithm is in the binding for (decision 0261,
    /// the owner's requirement of 2026-12-22: what is insecure is not in
    /// the binding at all).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Offered {
        /// The cryptography standard's own, or no algorithm but a field
        /// of X.509 the safe layer reads and writes.
        Standard,
        /// Compared with, never chosen: an identifier the safe layer says
        /// a peer's or a file's algorithm by, so that it is named and
        /// refused.
        Recognised,
        /// Below the standard, reachable for the one protocol or format
        /// that dictates it, under its standing exception; roadmap M4.122
        /// takes each out of the binding or decides it anew.
        Exception,
        /// Verified, never made: the scheme or the curve of a signature
        /// someone else made, set on a verifier alone (the owner's
        /// D-20261224-1413-3: a foreign signature is verified with every
        /// algorithm in common use, and atomos signs with its standard
        /// alone; EX-5). The binding does not stop a key of it signing by
        /// OpenSSL's defaults: `atomos-cryptography`'s keys, which sign
        /// only by the kinds its policy names, do.
        Verified,
    }

    /// Every symbol of `bindings.list` that names or reaches an
    /// algorithm, with what it is there for: the positive list of what the
    /// binding offers. A symbol added to the list in one of these families
    /// fails `the_algorithms_the_binding_offers_are_these_and_no_more`
    /// until it is a row here, its class said.
    const OFFERED: &[(&str, Offered, &str)] = &[
        (
            "BN_get_rfc2409_prime_1024",
            Offered::Exception,
            "the Secret Service's 1024-bit group (EX-5, decision 0242)",
        ),
        (
            "EVP_CIPHER_fetch",
            Offered::Standard,
            "AES-256-GCM-SIV; AES-128-SIV and AES-256-SIV, NTS's AEADs (RFC 8915); AES-128-GCM and AES-256-GCM, QUIC's packets (RFC 9001 section 5), AES-256-GCM also the object seal's segments; ChaCha20-Poly1305, age's key wrapping (RFC 8439); AES-128-ECB and AES-256-ECB inside `quic::HeaderProtection` alone, as the one-block mask of QUIC's header protection (RFC 9001 section 5.4.3); AES-128-CFB and AES-256-CFB under an IV of noughts inside `tpm_credential` alone, the encryption of TPM 2.0's credential protection (Part 1 section 24), which its HMAC authenticates; and, for the formats that dictate them, AES-256-CBC (PBES2 in an encrypted PKCS 8 key, RFC 8018) and AES-128-CBC (the Secret Service's transfer, EX-5, decision 0242); each fetched once by the crate's own name alone",
        ),
        (
            "EVP_KDF_fetch",
            Offered::Standard,
            "HKDF, TLS13-KDF (QUIC's packet keys, RFC 9001 section 5.1) and Argon2id, by the crate's own names alone",
        ),
        (
            "EVP_MAC_fetch",
            Offered::Standard,
            "HMAC over SHA-256, SHA-384 and SHA-512, by the crate's own name alone",
        ),
        (
            "EVP_MD_fetch",
            Offered::Standard,
            "every digest, each fetched once by the crate's own name alone (`md::Algorithm`): SHA-256, SHA-384 and SHA-512; and, for the formats that dictate them, MD5 (CHAP's response, dpkg's md5sums), SHA-1 (an OpenPGP v4 key's fingerprint and a revocation's digest, EX-5) and SHA-224 (an OpenPGP revocation's digest); SHA3-256, the HPKE suite MLKEM1024-P384's combiner (draft-irtf-cfrg-hybrid-kems), and SHAKE256, its key derivation and seed expansion (draft-ietf-hpke-pq)",
        ),
        (
            "EVP_PKEY_CTX_new_from_name",
            Offered::Standard,
            "ML-KEM-1024, ML-DSA-87 and Ed25519 from their seeds, and the Secret Service's DH, by the crate's own names alone",
        ),
        ("EVP_PKEY_EC", Offered::Standard, "P-384's keys"),
        ("EVP_PKEY_ED25519", Offered::Standard, "Ed25519"),
        (
            "EVP_PKEY_ED448",
            Offered::Recognised,
            "a peer's key, named by the TLS checker",
        ),
        ("EVP_PKEY_HMAC", Offered::Standard, "HMAC-SHA-2"),
        (
            "EVP_PKEY_RSA",
            Offered::Exception,
            "RSA where a peer or firmware dictates it (EX-1, EX-3b), a key someone else signed with (EX-5), and a TPM's endorsement key a credential's seed is encrypted to (EX-3)",
        ),
        (
            "EVP_PKEY_RSA_PSS",
            Offered::Verified,
            "an RSA key restricted to PSS (RFC 4055) that someone else signed with, and an \
             organisation's authority's key, weighed for its strength",
        ),
        ("EVP_PKEY_X25519", Offered::Standard, "X25519"),
        (
            "EVP_md_null",
            Offered::Standard,
            "no digest: a signature over the message itself",
        ),
        (
            "NID_X9_62_prime256v1",
            Offered::Recognised,
            "a device's P-256 key, and a key someone else signed with, named",
        ),
        (
            "NID_authority_key_identifier",
            Offered::Standard,
            "an X.509 extension",
        ),
        (
            "NID_basic_constraints",
            Offered::Standard,
            "an X.509 extension",
        ),
        (
            "NID_code_sign",
            Offered::Standard,
            "an extended key usage's purpose",
        ),
        (
            "NID_commonName",
            Offered::Standard,
            "an X.509 name's attribute",
        ),
        (
            "NID_countryName",
            Offered::Standard,
            "an X.509 name's attribute",
        ),
        (
            "NID_ct_precert_scts",
            Offered::Standard,
            "an X.509 extension: RFC 6962's embedded timestamps, read",
        ),
        (
            "NID_ecdsa_with_SHA384",
            Offered::Standard,
            "ECDSA with SHA-384",
        ),
        ("NID_ext_key_usage", Offered::Standard, "an X.509 extension"),
        (
            "NID_ext_req",
            Offered::Standard,
            "a certification request's attribute, its extensionRequest",
        ),
        ("NID_key_usage", Offered::Standard, "an X.509 extension"),
        (
            "NID_md5",
            Offered::Recognised,
            "a signature's digest, named and refused",
        ),
        ("NID_secp384r1", Offered::Standard, "P-384"),
        (
            "NID_secp521r1",
            Offered::Verified,
            "P-521, the curve of a key someone else signed with",
        ),
        (
            "NID_sha1",
            Offered::Recognised,
            "a signature's digest, named and refused",
        ),
        (
            "NID_sha256",
            Offered::Standard,
            "SHA-256, a signature's digest a certification request is judged by",
        ),
        (
            "NID_sha384",
            Offered::Standard,
            "SHA-384, a signature's digest a certification request is judged by",
        ),
        (
            "NID_sha512",
            Offered::Standard,
            "SHA-512, a signature's digest a certification request is judged by",
        ),
        (
            "NID_subject_alt_name",
            Offered::Standard,
            "an X.509 extension",
        ),
        (
            "NID_subject_key_identifier",
            Offered::Standard,
            "an X.509 extension",
        ),
        (
            "RSA_PKCS1_OAEP_PADDING",
            Offered::Exception,
            "RSAES-OAEP inside `tpm_credential` alone, the seed of a TPM credential for an RSA endorsement key, which the TPM dictates (EX-3; TPM 2.0 Part 1 Annex B.10.3): encryption alone, no decryption",
        ),
        (
            "RSA_PKCS1_PADDING",
            Offered::Exception,
            "RSA's PKCS 1 v1.5 signatures where RSA is dictated (EX-1, EX-3b), and one someone else made (EX-5)",
        ),
        (
            "RSA_PKCS1_PSS_PADDING",
            Offered::Verified,
            "RSASSA-PSS, set by a verifier alone (`sign::Verifier::set_rsa_pss`)",
        ),
        (
            "TLS1_1_VERSION",
            Offered::Exception,
            "the TLS checker's handshake, the test daemon's alone (decision 0074)",
        ),
        (
            "TLS1_2_VERSION",
            Offered::Exception,
            "a declared exception's tls_1_2, for the one server or site it names, narrowed to \
             ECDHE and 256-bit AEAD (Q-412, D-20261227-2253-12), and the TLS checker's \
             handshake, the test daemon's alone (decision 0074): no other client or server of \
             atomos's speaks TLS 1.2 (D-20261222-2056-2)",
        ),
        ("TLS1_3_VERSION", Offered::Standard, "TLS 1.3"),
        (
            "TLS1_VERSION",
            Offered::Exception,
            "the TLS checker's handshake, the test daemon's alone (decision 0074)",
        ),
    ];

    /// Whether `symbol` names or reaches an algorithm: a cipher's or a
    /// digest's constructor (`EVP_` and a lower-case name), a fetch by
    /// name, a kind of key (`EVP_PKEY_` and upper-case words), an object
    /// identifier, a one-shot digest, a padding, a protocol's version, or
    /// a fixed group.
    fn algorithmic(symbol: &str) -> bool {
        let words = |rest: &str| {
            !rest.is_empty()
                && rest
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        };
        symbol
            .strip_prefix("EVP_")
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_lowercase()))
            || symbol.ends_with("_fetch")
            || symbol.ends_with("_new_from_name")
            // The context's type and the selections of a key's parts are
            // words of no algorithm.
            || symbol.strip_prefix("EVP_PKEY_").is_some_and(|rest| {
                words(rest) && !["CTX", "KEYPAIR", "KEY_PARAMETERS", "PUBLIC_KEY"].contains(&rest)
            })
            || symbol.starts_with("NID_")
            || symbol
                .strip_prefix("SHA")
                .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
            || symbol.starts_with("MD5")
            || symbol.ends_with("_PADDING")
            || ["TLS", "SSL3", "DTLS"]
                .iter()
                .any(|prefix| symbol.starts_with(prefix) && symbol.ends_with("_VERSION"))
            || symbol.starts_with("BN_get_rfc")
    }

    /// Verifies: REQ-CRYPTO-268. Technique: exhaustive. Oracle: specification.
    #[test]
    fn the_algorithms_the_binding_offers_are_these_and_no_more() {
        let found: BTreeSet<&str> = listed().into_iter().filter(|s| algorithmic(s)).collect();
        let tabled: BTreeSet<&str> = OFFERED.iter().map(|(symbol, ..)| *symbol).collect();
        assert_eq!(tabled.len(), OFFERED.len(), "a symbol tabled twice");
        let unsaid: Vec<_> = found.difference(&tabled).collect();
        let gone: Vec<_> = tabled.difference(&found).collect();
        assert!(
            unsaid.is_empty(),
            "in the binding, not said what it is for: {unsaid:?}"
        );
        assert!(gone.is_empty(), "tabled, not in the binding: {gone:?}");
        // Nothing older than the standard is reachable by a name of the
        // caller's: every fetch by name is the crate's own, and what is
        // below the standard is the exceptions' list, each with its reason.
        let exceptions: Vec<&str> = OFFERED
            .iter()
            .filter(|(_, offered, _)| *offered == Offered::Exception)
            .map(|(symbol, ..)| *symbol)
            .collect();
        assert_eq!(
            exceptions,
            [
                "BN_get_rfc2409_prime_1024",
                "EVP_PKEY_RSA",
                "RSA_PKCS1_OAEP_PADDING",
                "RSA_PKCS1_PADDING",
                "TLS1_1_VERSION",
                "TLS1_2_VERSION",
                "TLS1_VERSION",
            ]
        );
        // What is verified and never made is the list of foreign
        // signatures' schemes and curves, each reached by a verifier alone.
        let verified: Vec<&str> = OFFERED
            .iter()
            .filter(|(_, offered, _)| *offered == Offered::Verified)
            .map(|(symbol, ..)| *symbol)
            .collect();
        assert_eq!(
            verified,
            ["EVP_PKEY_RSA_PSS", "NID_secp521r1", "RSA_PKCS1_PSS_PADDING"]
        );
        assert!(OFFERED.iter().all(|(_, _, why)| !why.is_empty()));
        // EX-3, keys inside a TPM, is cited by the TPM's own keys alone: an
        // RSA key, and OAEP to it, each for a TPM's endorsement key (the
        // coordinator's ruling of 2026-12-30). EX-3b is another exception.
        let cites_ex3 = |why: &str| {
            why.match_indices("EX-3").any(|(at, _)| {
                why.get(at + 4..)
                    .is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_alphanumeric()))
            })
        };
        let tpm: Vec<&str> = OFFERED
            .iter()
            .filter(|(_, _, why)| cites_ex3(why))
            .map(|(symbol, _, why)| {
                assert!(why.contains("TPM"), "{symbol} cites EX-3 for no TPM's key");
                *symbol
            })
            .collect();
        assert_eq!(tpm, ["EVP_PKEY_RSA", "RSA_PKCS1_OAEP_PADDING"]);
        assert!(!cites_ex3("EX-3b") && cites_ex3("EX-3;") && cites_ex3("EX-3"));
        // The families are what they say: a kind of key, of one word or
        // more, and a version are algorithms, their context and the
        // selections of a key's parts not.
        assert!(algorithmic("EVP_PKEY_DSA") && algorithmic("SSL3_VERSION"));
        assert!(algorithmic("EVP_PKEY_RSA_PSS") && algorithmic("EVP_PKEY_SM2"));
        assert!(algorithmic("MD5") && algorithmic("DTLS1_VERSION"));
        assert!(!algorithmic("EVP_PKEY_CTX") && !algorithmic("EVP_PKEY_KEYPAIR"));
        assert!(!algorithmic("EVP_PKEY_KEY_PARAMETERS") && !algorithmic("EVP_PKEY_PUBLIC_KEY"));
        assert!(!algorithmic("SHA256_CTX") && !algorithmic("SHA") && !algorithmic("EVP_PKEY_"));
        assert!(!algorithmic("SSL_CTRL_SET_MIN_PROTO_VERSION"));
    }

    /// Verifies: OS-1. Technique: exhaustive. Oracle: invariant -- each
    /// list sorted, and every symbol named by one list once: the lists
    /// split by subject name together what the one list did, none twice.
    #[test]
    fn the_list_is_sorted_and_names_each_symbol_once() {
        let mut every = 0;
        for (name, list, _, _) in LISTS {
            let lines: Vec<&str> = list
                .lines()
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .collect();
            let mut sorted = lines.clone();
            sorted.sort_unstable();
            sorted.dedup();
            assert_eq!(lines, sorted, "{name}");
            every += lines.len();
        }
        assert_eq!(listed().len(), every, "a symbol two lists name");
    }

    /// Verifies: OS-1. Technique: boundary. Oracle: specification.
    #[test]
    fn a_version_before_3_5_10_is_refused_and_3_5_10_and_later_are_run_against() {
        assert!(!supported(0x3040_0000), "3.4.0");
        assert!(!supported(0x304f_fff0), "the last 3.4");
        assert!(!supported(0x1010_1170), "1.1.1w");
        assert!(!supported(0x3050_0000), "3.5.0");
        assert!(!supported(0x3050_0090), "3.5.9");
        assert_eq!(MINIMUM_VERSION, 0x3050_00a0, "3.5.10");
        assert!(supported(0x3050_00a0), "3.5.10");
        assert!(supported(0x3050_00b0), "3.5.11");
        assert!(supported(0x3060_0000), "3.6.0");
        assert!(supported(0x4000_0000), "4.0.0");
    }

    /// Verifies: REQ-CRYPTO-269, OS-5. Technique: state-transition. Oracle: specification.
    ///
    /// The one slot of every algorithm fetched once: a refused fetch leaves
    /// it empty; the first fetch is kept and answered after, no fetch made
    /// again; and a fetch that finds the slot filled meanwhile -- another
    /// thread's kept first -- is dropped, its reference given back.
    #[test]
    fn a_slot_keeps_its_first_fetch_and_gives_a_later_one_back() {
        /// A fetched value that counts its drops.
        #[derive(Debug, PartialEq, Eq)]
        struct Counted(u8);
        thread_local! {
            static DROPPED: Cell<u32> = const { Cell::new(0) };
        }
        impl Drop for Counted {
            fn drop(&mut self) {
                DROPPED.with(|dropped| dropped.set(dropped.get() + 1));
            }
        }
        static SLOT: OnceLock<Counted> = OnceLock::new();
        static RACED: OnceLock<Counted> = OnceLock::new();
        assert_eq!(kept(&SLOT, || Err::<Counted, _>("refused")), Err("refused"));
        assert!(SLOT.get().is_none());
        assert_eq!(kept(&SLOT, || Ok::<_, ()>(Counted(1))), Ok(&Counted(1)));
        let fetched = Cell::new(false);
        let again = kept(&SLOT, || {
            fetched.set(true);
            Ok::<_, ()>(Counted(2))
        });
        assert_eq!((again, fetched.get()), (Ok(&Counted(1)), false));
        let before = DROPPED.with(Cell::get);
        let raced = kept(&RACED, || {
            assert!(RACED.set(Counted(3)).is_ok());
            Ok::<_, ()>(Counted(4))
        });
        let after = DROPPED.with(Cell::get);
        assert_eq!(after, before + 1, "the later fetch given back");
        assert_eq!(raced.map(|kept| kept.0), Ok(3), "the first kept");
    }

    /// `version` (`0xMNN00PP0`) as a release is named: `3.5.10`.
    fn release(version: u64) -> String {
        format!(
            "{}.{}.{}",
            version >> 28,
            (version >> 20) & 0xff,
            (version >> 4) & 0xff
        )
    }

    /// The release of libssl the Debian package in `manifest` depends on
    /// at least, beside what dpkg-shlibdeps reads ($auto): the `X` of its
    /// `libssl3t64 (>= X)`, read from the `depends` line of
    /// `[package.metadata.deb]`, which cargo-deb writes into the package's
    /// `Depends` word for word.
    fn packaged_floor(manifest: &str) -> Option<&str> {
        manifest
            .lines()
            .skip_while(|line| *line != "[package.metadata.deb]")
            .take_while(|line| *line == "[package.metadata.deb]" || !line.starts_with('['))
            .find_map(|line| line.strip_prefix("depends = "))?
            .split(',')
            .find_map(|word| {
                word.trim()
                    .trim_matches('"')
                    .trim()
                    .strip_prefix("libssl3t64 (>= ")
            })?
            .split_once(')')
            .map(|(version, _)| version)
    }

    #[test]
    fn the_release_package_depends_on_libssl_at_the_floor() {
        assert_eq!(release(0x3050_00a0), "3.5.10");
        assert_eq!(release(0x3060_0000), "3.6.0");
        assert_eq!(release(0x4000_0010), "4.0.1");
        let manifest = include_str!("../../../atomos-cli/Cargo.toml");
        assert_eq!(
            packaged_floor(manifest),
            Some(release(MINIMUM_VERSION).as_str()),
            "crates/atomos-cli/Cargo.toml's `depends` names `libssl3t64 (>= {})`, the floor",
            release(MINIMUM_VERSION)
        );
    }

    /// The breaker of the test above: a package that leaves libssl's release
    /// to $auto, names it outside its `[package.metadata.deb]` or below the
    /// floor is told.
    #[test]
    fn a_package_without_libssl_at_the_floor_is_told() {
        let deb = |depends: &str| {
            format!(
                "[package]\nname = \"atomos-cli\"\n\n[package.metadata.deb]\n{depends}\nname = \"atomos\"\n"
            )
        };
        let floor = release(MINIMUM_VERSION);
        assert_eq!(packaged_floor(&deb("depends = \"$auto\"")), None);
        assert_eq!(
            packaged_floor(&deb("depends = \"$auto, libssl3t64 (>= 3.5.0)\"")),
            Some("3.5.0")
        );
        assert_ne!(
            packaged_floor(&deb("depends = \"$auto, libssl3t64 (>= 3.5.0)\"")),
            Some(floor.as_str())
        );
        assert_eq!(
            packaged_floor(&format!(
                "[package.metadata.other]\ndepends = \"libssl3t64 (>= {floor})\"\n"
            )),
            None
        );
        assert_eq!(
            packaged_floor(&deb(&format!(
                "depends = \"libssl3t64 (>= {floor}), $auto\""
            ))),
            Some(floor.as_str())
        );
    }

    /// The rows of the fix table in `text`: each line, a doc comment's `/// `
    /// set aside, whose first cell is a release (`| 3.5.10 | ...`).
    fn fixes(text: &str) -> Vec<&str> {
        text.lines()
            .map(str::trim_start)
            .map(|line| line.strip_prefix("/// ").unwrap_or(line))
            .filter(|line| {
                line.strip_prefix("| ")
                    .is_some_and(|cell| cell.starts_with(|c: char| c.is_ascii_digit()))
            })
            .collect()
    }

    #[test]
    fn the_floor_s_table_is_decision_0261_s() {
        let here = fixes(include_str!("mod.rs"));
        let decided = fixes(include_str!(
            "../../../../docs/decisions/0261-atomos-openssl-the-one-openssl-boundary.md"
        ));
        assert!(
            here.last()
                .is_some_and(|row| row.starts_with(&format!("| {} |", release(MINIMUM_VERSION)))),
            "the table's last row is the floor's release: {here:#?}"
        );
        assert_eq!(
            here, decided,
            "MINIMUM_VERSION's table and decision 0261's amendment differ"
        );
    }

    /// The breaker of the test above: a row one table has and the other
    /// lacks, or a row worded otherwise, is told; the doc comment's marks
    /// are not.
    #[test]
    fn a_fix_table_that_differs_by_a_row_is_told() {
        let doc =
            "/// | Fixed in | Defect |\n/// |---|---|\n/// | 3.5.5 | one |\n/// | 3.5.10 | two |\n";
        let same = "| Fixed in | Defect |\n| --- | --- |\n| 3.5.5 | one |\n| 3.5.10 | two |\n";
        assert_eq!(fixes(doc), ["| 3.5.5 | one |", "| 3.5.10 | two |"]);
        assert_eq!(fixes(doc), fixes(same));
        assert_ne!(fixes(doc), fixes("| 3.5.5 | one |\n"));
        assert_ne!(
            fixes(doc),
            fixes("| 3.5.5 | one |\n| 3.5.10 | two, worded otherwise |\n")
        );
        assert_ne!(fixes(doc), fixes(&format!("{same}| 3.5.11 | three |\n")));
    }

    /// Verifies: OS-1, OS-2. Technique: partition. Oracle: observation.
    #[test]
    fn the_library_linked_is_3_5_10_or_newer_and_initialises() {
        init();
        init();
        // SAFETY: OS-1: `OpenSSL_version_num` takes nothing and reads a
        // constant of the library.
        let version = unsafe { ffi::OpenSSL_version_num() };
        assert!(supported(version), "{version:#x}");
    }

    /// The names of the symbol versions this program needs from the shared
    /// object named `file`, read from its own ELF image by the one reader
    /// of ELF: what its `DT_VERNEED` requires of that library.
    fn version_needs(image: &[u8], file: &str) -> Vec<String> {
        atomos_elf::symbols(image)
            .unwrap_or_else(|why| panic!("the test program's own image: {why}"))
            .requirements
            .into_iter()
            .filter(|requirement| requirement.library == file)
            .flat_map(|requirement| requirement.versions)
            .map(|version| version.name)
            .collect()
    }

    /// Verifies: OS-1. Technique: partition. Oracle: observation.
    #[test]
    fn the_program_needs_libcrypto_s_symbol_version_of_3_5() {
        init();
        let image = std::fs::read("/proc/self/exe").expect("the test program's own image");
        let needs = version_needs(&image, "libcrypto.so.3");
        assert!(
            needs.iter().any(|name| name == "OPENSSL_3.5.0"),
            "the program does not need OPENSSL_3.5.0 of libcrypto.so.3, so the loader would \
             start it against an older one: {needs:?}"
        );
    }

    /// Verifies: OS-2, OS-9. Technique: partition. Oracle: specification.
    #[test]
    fn init_from_many_threads_at_once_returns_in_each_with_openssl_initialised() {
        let threads: Vec<_> = (0..8).map(|_| std::thread::spawn(init)).collect();
        for thread in threads {
            thread.join().expect("init returned in its thread");
        }
        assert!(INIT.is_completed());
    }

    /// The variable under which [`a_constructor_initialises_openssl_first`]
    /// starts the test program again, naming the one constructor that is
    /// to be the first call of the crate in that process.
    const FIRST_CALL: &str = "ATOMOS_OPENSSL_FIRST_CALL";

    /// The constructors of the core modules, each by the name
    /// [`FIRST_CALL`] gives it, the initialisation it is to have run, and
    /// the call that makes its object.
    const CONSTRUCTORS: [(&str, &Once, fn()); 13] = [
        ("MemBio::new", &INIT, || {
            drop(bio::MemBio::new().expect("a memory BIO"));
        }),
        ("MemBioSlice::new", &INIT, || {
            drop(bio::MemBioSlice::new(b"bytes").expect("a memory BIO over bytes"));
        }),
        ("CipherCtx::new", &INIT, || {
            drop(cipher_ctx::CipherCtx::new().expect("a cipher context"));
        }),
        ("Cipher::aes_256_gcm_siv", &INIT, || {
            drop(cipher::Cipher::aes_256_gcm_siv().expect("AES-256-GCM-SIV"));
        }),
        ("Cipher::aes_256_gcm", &INIT, || {
            drop(cipher::Cipher::aes_256_gcm().expect("AES-256-GCM"));
        }),
        (
            "ErrorStack::get",
            &CRYPTO,
            || drop(error::ErrorStack::get()),
        ),
        ("hash::hash", &CRYPTO, || {
            assert!(
                !hash::hash(hash::MessageDigest::sha256(), b"bytes")
                    .expect("a digest")
                    .is_empty()
            );
        }),
        ("hash::Hasher::new", &CRYPTO, || {
            drop(hash::Hasher::new(hash::MessageDigest::md5()).expect("a hasher"));
        }),
        ("rand_bytes", &INIT, || {
            rand::rand_bytes(&mut [0; 8]).expect("random bytes");
        }),
        ("rand_priv_bytes", &INIT, || {
            rand::rand_priv_bytes(&mut [0; 8]).expect("random bytes");
        }),
        ("sha::sha256", &CRYPTO, || {
            assert_eq!(sha::sha256(b"bytes").len(), 32);
        }),
        ("sha::Sha256::new", &CRYPTO, || {
            drop(sha::Sha256::new());
        }),
        ("Md::sha256", &CRYPTO, || {
            assert_eq!(md::Md::sha256().size(), 32);
        }),
    ];

    /// Verifies: OS-2. Technique: partition. Oracle: specification.
    ///
    /// In a process of its own for each constructor, where nothing of the
    /// crate ran before it, the constructor initialises OpenSSL before it
    /// reaches it: a digest -- fetched once or through the digest interface
    /// -- and the error queue libcrypto alone, every other the whole
    /// library.
    #[test]
    fn a_constructor_initialises_openssl_first() {
        if let Ok(first) = std::env::var(FIRST_CALL) {
            let (_, initialised, construct) = CONSTRUCTORS
                .iter()
                .find(|(name, ..)| *name == first)
                .expect("a constructor of the list");
            assert!(
                !CRYPTO.is_completed() && !INIT.is_completed(),
                "OpenSSL was initialised before {first} ran"
            );
            construct();
            assert!(
                initialised.is_completed() && CRYPTO.is_completed(),
                "{first} did not initialise OpenSSL"
            );
            return;
        }
        let program = std::env::current_exe().expect("the test program");
        for (name, ..) in CONSTRUCTORS {
            let run = atomos_testkit::run::command(&program)
                .args([
                    "--exact",
                    "raw::tests::a_constructor_initialises_openssl_first",
                    "--test-threads=1",
                    "--nocapture",
                ])
                .env(FIRST_CALL, name)
                .output()
                .expect("the test program started again");
            let said = String::from_utf8_lossy(&run.stdout);
            assert!(
                run.status.success() && said.contains("1 passed"),
                "{name}: {}\n{said}\n{}",
                run.status,
                String::from_utf8_lossy(&run.stderr)
            );
        }
    }
}
