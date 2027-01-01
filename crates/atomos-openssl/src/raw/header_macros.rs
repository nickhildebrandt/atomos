// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! What OpenSSL's headers define as a macro or a `static inline` function,
//! which bindgen cannot declare: there is no symbol to link. Each item here
//! is the definition the header gives, in Rust -- a control call under the
//! name of what it controls, a function's former name, a constant the
//! header computes -- and nothing more.
//!
//! Written from OpenSSL 3.5's headers (Debian 13's libssl-dev,
//! `/usr/include/openssl`); each item names the header and the definition
//! it follows.

#![expect(
    non_snake_case,
    non_camel_case_types,
    non_upper_case_globals,
    reason = "OpenSSL's own names, as its headers define them"
)]

use std::ffi::{c_char, c_int, c_long, c_ulong, c_void};
use std::ptr;

use super::ffi::{
    BIO, BIO_CTRL_INFO, BIO_FLAGS_READ, BIO_FLAGS_RWS, BIO_FLAGS_SHOULD_RETRY, BIO_FLAGS_WRITE,
    BIO_clear_flags, BIO_ctrl, BIO_set_flags, CRYPTO_free, ERR_LIB_MASK, ERR_LIB_OFFSET,
    ERR_LIB_SYS, ERR_REASON_MASK, EVP_CIPHER, EVP_CIPHER_CTX, EVP_CIPHER_CTX_get_block_size,
    EVP_CIPHER_CTX_get_iv_length, EVP_CIPHER_CTX_get_key_length, EVP_CIPHER_get_block_size,
    EVP_CIPHER_get_flags, EVP_CIPHER_get_iv_length, EVP_CIPHER_get_key_length, EVP_MD,
    EVP_MD_get_size, EVP_MD_get_type, EVP_PKEY, EVP_PKEY_get_bits, EVP_PKEY_get_id, SSL,
    SSL_CTRL_EXTRA_CHAIN_CERT, SSL_CTRL_MODE, SSL_CTRL_SET_GROUPS_LIST, SSL_CTRL_SET_MAX_CERT_LIST,
    SSL_CTRL_SET_MAX_PROTO_VERSION, SSL_CTRL_SET_MIN_PROTO_VERSION, SSL_CTRL_SET_READ_AHEAD,
    SSL_CTRL_SET_SESS_CACHE_MODE, SSL_CTRL_SET_TLSEXT_HOSTNAME, SSL_CTRL_SET_VERIFY_CERT_STORE,
    SSL_CTX, SSL_CTX_ctrl, SSL_ctrl, TLSEXT_NAMETYPE_host_name, X509, X509_STORE,
};

// bn.h: `# define BN_ULONG unsigned long`, under SIXTY_FOUR_BIT_LONG, which
// Debian's amd64 and arm64 configurations define.

/// A word of a big number, `BN_ULONG` (bn.h, `SIXTY_FOUR_BIT_LONG`).
pub(crate) type BN_ULONG = c_ulong;

// crypto.h: `#define OPENSSL_free(addr) CRYPTO_free(addr, OPENSSL_FILE,
// OPENSSL_LINE)`; the file and line are only read by a debugging build of
// the library's allocator.

/// Frees memory OpenSSL allocated (crypto.h, `OPENSSL_free`).
///
/// # Safety
///
/// `addr` is null, or memory OpenSSL allocated and nothing else frees.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn OPENSSL_free(addr: *mut c_void) {
    // SAFETY: OS-3: the caller's contract; the file name is a C string literal.
    unsafe { CRYPTO_free(addr, c"atomos-openssl".as_ptr(), 0) }
}

// bio.h: `#define BIO_get_mem_data(b, pp) BIO_ctrl(b, BIO_CTRL_INFO, 0,
// (char *)(pp))`.

/// The data of a memory BIO and its length (bio.h, `BIO_get_mem_data`).
///
/// # Safety
///
/// `b` is a memory BIO; `pp` is where OpenSSL writes the data's address.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn BIO_get_mem_data(b: *mut BIO, pp: *mut *mut c_char) -> c_long {
    // SAFETY: OS-3: the caller's contract.
    unsafe { BIO_ctrl(b, BIO_CTRL_INFO, 0, pp.cast::<c_void>()) }
}

// bio.h: a BIO's retry flags, `BIO_set_flags` and `BIO_clear_flags` with
// `BIO_FLAGS_SHOULD_RETRY` and the direction.

/// bio.h: `#define BIO_set_retry_read(b) BIO_set_flags(b,
/// (BIO_FLAGS_READ|BIO_FLAGS_SHOULD_RETRY))`.
///
/// # Safety
///
/// `b` is a valid BIO.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn BIO_set_retry_read(b: *mut BIO) {
    // SAFETY: OS-3: the caller's contract.
    unsafe { BIO_set_flags(b, BIO_FLAGS_READ | BIO_FLAGS_SHOULD_RETRY) }
}

/// bio.h: `#define BIO_set_retry_write(b) BIO_set_flags(b,
/// (BIO_FLAGS_WRITE|BIO_FLAGS_SHOULD_RETRY))`.
///
/// # Safety
///
/// `b` is a valid BIO.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn BIO_set_retry_write(b: *mut BIO) {
    // SAFETY: OS-3: the caller's contract.
    unsafe { BIO_set_flags(b, BIO_FLAGS_WRITE | BIO_FLAGS_SHOULD_RETRY) }
}

/// bio.h: `#define BIO_clear_retry_flags(b) BIO_clear_flags(b,
/// (BIO_FLAGS_RWS|BIO_FLAGS_SHOULD_RETRY))`.
///
/// # Safety
///
/// `b` is a valid BIO.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn BIO_clear_retry_flags(b: *mut BIO) {
    // SAFETY: OS-3: the caller's contract.
    unsafe { BIO_clear_flags(b, BIO_FLAGS_RWS | BIO_FLAGS_SHOULD_RETRY) }
}

// err.h: an error code is a library and a reason, or a system error (its top
// bit set, `ERR_SYSTEM_FLAG`, which is `(unsigned int)INT_MAX + 1`), whose
// reason is the `errno` value below it (`ERR_SYSTEM_MASK`, `INT_MAX`).

/// The flag of a system error in an error code (err.h, `ERR_SYSTEM_FLAG`).
pub(crate) const ERR_SYSTEM_FLAG: c_ulong = c_int::MAX as c_ulong + 1;
/// The `errno` value of a system error code (err.h, `ERR_SYSTEM_MASK`).
pub(crate) const ERR_SYSTEM_MASK: c_ulong = c_int::MAX as c_ulong;

/// The library an error code names (err.h, `ERR_GET_LIB`, a `static inline`
/// function).
#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "masked to ERR_LIB_MASK, 0xFF, which an int holds, as the header's own conversion"
)]
pub(crate) fn ERR_GET_LIB(errcode: c_ulong) -> c_int {
    if errcode & ERR_SYSTEM_FLAG != 0 {
        return ERR_LIB_SYS;
    }
    ((errcode >> ERR_LIB_OFFSET) & ERR_LIB_MASK as c_ulong) as c_int
}

/// The reason an error code names (err.h, `ERR_GET_REASON`, a `static
/// inline` function).
#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "masked to ERR_REASON_MASK or ERR_SYSTEM_MASK, both at most INT_MAX, as the header's own conversion"
)]
pub(crate) fn ERR_GET_REASON(errcode: c_ulong) -> c_int {
    let mask = if errcode & ERR_SYSTEM_FLAG == 0 {
        ERR_REASON_MASK as c_ulong
    } else {
        ERR_SYSTEM_MASK
    };
    (errcode & mask) as c_int
}

// evp.h: the names before 3.0 of the `get` functions, kept as macros.

/// evp.h: `#define EVP_MD_type EVP_MD_get_type`.
///
/// # Safety
///
/// `md` is a valid digest.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn EVP_MD_type(md: *const EVP_MD) -> c_int {
    // SAFETY: OS-3: the caller's contract.
    unsafe { EVP_MD_get_type(md) }
}

/// evp.h: `#define EVP_MD_size EVP_MD_get_size`.
///
/// # Safety
///
/// `md` is a valid digest.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn EVP_MD_size(md: *const EVP_MD) -> c_int {
    // SAFETY: OS-3: the caller's contract.
    unsafe { EVP_MD_get_size(md) }
}

/// evp.h: `#define EVP_CIPHER_flags EVP_CIPHER_get_flags`.
///
/// # Safety
///
/// `cipher` is a valid cipher.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn EVP_CIPHER_flags(cipher: *const EVP_CIPHER) -> c_ulong {
    // SAFETY: OS-3: the caller's contract.
    unsafe { EVP_CIPHER_get_flags(cipher) }
}

/// evp.h: `#define EVP_CIPHER_block_size EVP_CIPHER_get_block_size`.
///
/// # Safety
///
/// `cipher` is a valid cipher.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn EVP_CIPHER_block_size(cipher: *const EVP_CIPHER) -> c_int {
    // SAFETY: OS-3: the caller's contract.
    unsafe { EVP_CIPHER_get_block_size(cipher) }
}

/// evp.h: `#define EVP_CIPHER_key_length EVP_CIPHER_get_key_length`.
///
/// # Safety
///
/// `cipher` is a valid cipher.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn EVP_CIPHER_key_length(cipher: *const EVP_CIPHER) -> c_int {
    // SAFETY: OS-3: the caller's contract.
    unsafe { EVP_CIPHER_get_key_length(cipher) }
}

/// evp.h: `#define EVP_CIPHER_iv_length EVP_CIPHER_get_iv_length`.
///
/// # Safety
///
/// `cipher` is a valid cipher.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn EVP_CIPHER_iv_length(cipher: *const EVP_CIPHER) -> c_int {
    // SAFETY: OS-3: the caller's contract.
    unsafe { EVP_CIPHER_get_iv_length(cipher) }
}

/// evp.h: `#define EVP_CIPHER_CTX_block_size EVP_CIPHER_CTX_get_block_size`.
///
/// # Safety
///
/// `ctx` is a valid cipher context.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn EVP_CIPHER_CTX_block_size(ctx: *const EVP_CIPHER_CTX) -> c_int {
    // SAFETY: OS-3: the caller's contract.
    unsafe { EVP_CIPHER_CTX_get_block_size(ctx) }
}

/// evp.h: `#define EVP_CIPHER_CTX_key_length EVP_CIPHER_CTX_get_key_length`.
///
/// # Safety
///
/// `ctx` is a valid cipher context.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn EVP_CIPHER_CTX_key_length(ctx: *const EVP_CIPHER_CTX) -> c_int {
    // SAFETY: OS-3: the caller's contract.
    unsafe { EVP_CIPHER_CTX_get_key_length(ctx) }
}

/// evp.h: `#define EVP_CIPHER_CTX_iv_length EVP_CIPHER_CTX_get_iv_length`.
///
/// # Safety
///
/// `ctx` is a valid cipher context.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn EVP_CIPHER_CTX_iv_length(ctx: *const EVP_CIPHER_CTX) -> c_int {
    // SAFETY: OS-3: the caller's contract.
    unsafe { EVP_CIPHER_CTX_get_iv_length(ctx) }
}

/// evp.h: `#define EVP_PKEY_id EVP_PKEY_get_id`.
///
/// # Safety
///
/// `pkey` is a valid key.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn EVP_PKEY_id(pkey: *const EVP_PKEY) -> c_int {
    // SAFETY: OS-3: the caller's contract.
    unsafe { EVP_PKEY_get_id(pkey) }
}

/// evp.h: `#define EVP_PKEY_bits EVP_PKEY_get_bits`.
///
/// # Safety
///
/// `pkey` is a valid key.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn EVP_PKEY_bits(pkey: *const EVP_PKEY) -> c_int {
    // SAFETY: OS-3: the caller's contract.
    unsafe { EVP_PKEY_get_bits(pkey) }
}

// ssl.h: the options, `SSL_OP_BIT(n)`, which is `(uint64_t)1 << n`.

/// ssl.h: `SSL_OP_TLSEXT_PADDING`, `SSL_OP_BIT(4)`.
pub(crate) const SSL_OP_TLSEXT_PADDING: u64 = 1 << 4;
/// ssl.h: `SSL_OP_SAFARI_ECDHE_ECDSA_BUG`, `SSL_OP_BIT(6)`.
pub(crate) const SSL_OP_SAFARI_ECDHE_ECDSA_BUG: u64 = 1 << 6;
/// ssl.h: `SSL_OP_IGNORE_UNEXPECTED_EOF`, `SSL_OP_BIT(7)`: a stream that
/// ends without the peer's `close_notify` read as closed. Never set by
/// atomos; cleared from every context (decision 0261, amended 2026-12-23).
pub(crate) const SSL_OP_IGNORE_UNEXPECTED_EOF: u64 = 1 << 7;
/// ssl.h: `SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS`, `SSL_OP_BIT(11)`.
pub(crate) const SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS: u64 = 1 << 11;
/// ssl.h: `SSL_OP_NO_TICKET`, `SSL_OP_BIT(14)`.
pub(crate) const SSL_OP_NO_TICKET: u64 = 1 << 14;
/// ssl.h: `SSL_OP_NO_COMPRESSION`, `SSL_OP_BIT(17)`.
pub(crate) const SSL_OP_NO_COMPRESSION: u64 = 1 << 17;
/// ssl.h: `SSL_OP_CIPHER_SERVER_PREFERENCE`, `SSL_OP_BIT(22)`.
pub(crate) const SSL_OP_CIPHER_SERVER_PREFERENCE: u64 = 1 << 22;
/// ssl.h: `SSL_OP_NO_SSLv3`, `SSL_OP_BIT(25)`.
pub(crate) const SSL_OP_NO_SSLv3: u64 = 1 << 25;
/// ssl.h: `SSL_OP_CRYPTOPRO_TLSEXT_BUG`, `SSL_OP_BIT(31)`.
pub(crate) const SSL_OP_CRYPTOPRO_TLSEXT_BUG: u64 = 1 << 31;
/// ssl.h: `SSL_OP_NO_TX_CERTIFICATE_COMPRESSION`, `SSL_OP_BIT(32)`: no
/// certificate sent compressed (RFC 8879), the peer's offer ignored. Set in
/// every context (decision 0261, item 5, amended 2026-12-26).
pub(crate) const SSL_OP_NO_TX_CERTIFICATE_COMPRESSION: u64 = 1 << 32;
/// ssl.h: `SSL_OP_NO_RX_CERTIFICATE_COMPRESSION`, `SSL_OP_BIT(33)`: no
/// `compress_certificate` extension offered, so no compressed certificate
/// is received (RFC 8879). Set in every context, as the one above.
pub(crate) const SSL_OP_NO_RX_CERTIFICATE_COMPRESSION: u64 = 1 << 33;
/// ssl.h: `SSL_OP_ALL`, "various bug workarounds that should be rather
/// harmless".
pub(crate) const SSL_OP_ALL: u64 = SSL_OP_CRYPTOPRO_TLSEXT_BUG
    | SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS
    | SSL_OP_TLSEXT_PADDING
    | SSL_OP_SAFARI_ECDHE_ECDSA_BUG;

// ssl.h and tls1.h: the settings made through `SSL_CTX_ctrl` and `SSL_ctrl`.

/// ssl.h: `SSL_CTX_set_mode(ctx, op)`, `SSL_CTX_ctrl(ctx, SSL_CTRL_MODE,
/// op, NULL)`; answers the mode now set.
///
/// # Safety
///
/// `ctx` is a valid context.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn SSL_CTX_set_mode(ctx: *mut SSL_CTX, op: c_long) -> c_long {
    // SAFETY: OS-3: the caller's contract; the control reads no pointer.
    unsafe { SSL_CTX_ctrl(ctx, SSL_CTRL_MODE, op, ptr::null_mut()) }
}

/// ssl.h: `SSL_CTX_set_read_ahead(ctx, m)`, `SSL_CTX_ctrl(ctx,
/// SSL_CTRL_SET_READ_AHEAD, m, NULL)`; answers the setting it replaced.
///
/// # Safety
///
/// `ctx` is a valid context.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn SSL_CTX_set_read_ahead(ctx: *mut SSL_CTX, m: c_long) -> c_long {
    // SAFETY: OS-3: the caller's contract; the control reads no pointer.
    unsafe { SSL_CTX_ctrl(ctx, SSL_CTRL_SET_READ_AHEAD, m, ptr::null_mut()) }
}

/// ssl.h: `SSL_CTX_set_session_cache_mode(ctx, m)`.
///
/// # Safety
///
/// `ctx` is a valid context.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn SSL_CTX_set_session_cache_mode(ctx: *mut SSL_CTX, m: c_long) -> c_long {
    // SAFETY: OS-3: the caller's contract; the control reads no pointer.
    unsafe { SSL_CTX_ctrl(ctx, SSL_CTRL_SET_SESS_CACHE_MODE, m, ptr::null_mut()) }
}

/// ssl.h: `SSL_CTX_set_max_cert_list(ctx, m)`, `SSL_CTX_ctrl(ctx,
/// SSL_CTRL_SET_MAX_CERT_LIST, m, NULL)`; answers the bound it had.
///
/// # Safety
///
/// `ctx` is a valid context.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn SSL_CTX_set_max_cert_list(ctx: *mut SSL_CTX, m: c_long) -> c_long {
    // SAFETY: OS-3: the caller's contract; the control reads no pointer.
    unsafe { SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MAX_CERT_LIST, m, ptr::null_mut()) }
}

/// ssl.h: `SSL_CTX_set_min_proto_version(ctx, version)`.
///
/// # Safety
///
/// `ctx` is a valid context.
#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "the control answers 1 or 0 (ssl_lib.c), and the header's macro is used as an int"
)]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn SSL_CTX_set_min_proto_version(ctx: *mut SSL_CTX, version: c_int) -> c_int {
    // SAFETY: OS-3: the caller's contract; the control reads no pointer.
    let answer = unsafe {
        SSL_CTX_ctrl(
            ctx,
            SSL_CTRL_SET_MIN_PROTO_VERSION,
            c_long::from(version),
            ptr::null_mut(),
        )
    };
    answer as c_int
}

/// ssl.h: `SSL_CTX_set_max_proto_version(ctx, version)`.
///
/// # Safety
///
/// `ctx` is a valid context.
#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "the control answers 1 or 0 (ssl_lib.c), and the header's macro is used as an int"
)]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn SSL_CTX_set_max_proto_version(ctx: *mut SSL_CTX, version: c_int) -> c_int {
    // SAFETY: OS-3: the caller's contract; the control reads no pointer.
    let answer = unsafe {
        SSL_CTX_ctrl(
            ctx,
            SSL_CTRL_SET_MAX_PROTO_VERSION,
            c_long::from(version),
            ptr::null_mut(),
        )
    };
    answer as c_int
}

/// ssl.h: `SSL_CTX_add_extra_chain_cert(ctx, x509)`; the context takes the
/// certificate's reference on success.
///
/// # Safety
///
/// `ctx` is a valid context and `x509` a certificate whose reference the
/// caller hands over.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn SSL_CTX_add_extra_chain_cert(ctx: *mut SSL_CTX, x509: *mut X509) -> c_long {
    // SAFETY: OS-3: the caller's contract.
    unsafe { SSL_CTX_ctrl(ctx, SSL_CTRL_EXTRA_CHAIN_CERT, 0, x509.cast::<c_void>()) }
}

/// ssl.h: `SSL_CTX_set0_verify_cert_store(ctx, st)`; the context takes the
/// store's reference.
///
/// # Safety
///
/// `ctx` is a valid context and `st` a store whose reference the caller
/// hands over.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn SSL_CTX_set0_verify_cert_store(
    ctx: *mut SSL_CTX,
    st: *mut X509_STORE,
) -> c_long {
    // SAFETY: OS-3: the caller's contract.
    unsafe { SSL_CTX_ctrl(ctx, SSL_CTRL_SET_VERIFY_CERT_STORE, 0, st.cast::<c_void>()) }
}

/// ssl.h: `SSL_CTX_set1_groups_list(ctx, s)`; the list is copied.
///
/// # Safety
///
/// `ctx` is a valid context and `s` a NUL-terminated string.
#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "the control answers 1 or 0 (ssl_lib.c), and the header's macro is used as an int"
)]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn SSL_CTX_set1_groups_list(ctx: *mut SSL_CTX, s: *const c_char) -> c_int {
    // SAFETY: OS-3, OS-7: the caller's contract; OpenSSL only reads the
    // string, and copies it.
    let answer = unsafe {
        SSL_CTX_ctrl(
            ctx,
            SSL_CTRL_SET_GROUPS_LIST,
            0,
            s.cast_mut().cast::<c_void>(),
        )
    };
    answer as c_int
}

/// ssl.h: `SSL_set1_groups_list(s, str)`; the list is copied.
///
/// # Safety
///
/// `s` is a valid connection and `list` a NUL-terminated string.
#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "the control answers 1 or 0 (ssl_lib.c), and the header's macro is used as an int"
)]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn SSL_set1_groups_list(s: *mut SSL, list: *const c_char) -> c_int {
    // SAFETY: OS-3, OS-7: the caller's contract; OpenSSL only reads the
    // string, and copies it.
    let answer = unsafe {
        SSL_ctrl(
            s,
            SSL_CTRL_SET_GROUPS_LIST,
            0,
            list.cast_mut().cast::<c_void>(),
        )
    };
    answer as c_int
}

/// tls1.h: `SSL_set_tlsext_host_name(s, name)`; the name is copied.
///
/// # Safety
///
/// `s` is a valid connection and `name` a NUL-terminated string.
#[inline]
// SAFETY: OS-1: as unsafe to call as the C function or macro it stands for;
// its `# Safety` says what the caller holds.
pub(crate) unsafe fn SSL_set_tlsext_host_name(s: *mut SSL, name: *mut c_char) -> c_long {
    // SAFETY: OS-3: the caller's contract; OpenSSL only reads the string.
    unsafe {
        SSL_ctrl(
            s,
            SSL_CTRL_SET_TLSEXT_HOSTNAME,
            c_long::from(TLSEXT_NAMETYPE_host_name),
            name.cast::<c_void>(),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::c_ulong;

    use super::{
        ERR_GET_LIB, ERR_GET_REASON, ERR_LIB_SYS, ERR_SYSTEM_FLAG, SSL_OP_ALL,
        SSL_OP_IGNORE_UNEXPECTED_EOF, SSL_OP_NO_COMPRESSION, SSL_OP_NO_RX_CERTIFICATE_COMPRESSION,
        SSL_OP_NO_TICKET, SSL_OP_NO_TX_CERTIFICATE_COMPRESSION,
    };

    /// Verifies: OS-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_system_error_code_names_the_system_library_and_its_errno() {
        let code = ERR_SYSTEM_FLAG | 2;
        assert_eq!(ERR_GET_LIB(code), ERR_LIB_SYS);
        assert_eq!(ERR_GET_REASON(code), 2);
    }

    /// Verifies: OS-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_library_error_code_splits_at_the_header_s_offset() {
        // ERR_PACK(lib, 0, reason) of err.h.
        let code: c_ulong = (20 << 23) | 0x41;
        assert_eq!(ERR_GET_LIB(code), 20);
        assert_eq!(ERR_GET_REASON(code), 0x41);
    }

    /// Verifies: OS-1. Technique: partition. Oracle: specification.
    #[test]
    fn the_options_are_the_header_s_bits() {
        assert_eq!(SSL_OP_ALL, 0x8000_0850);
        assert_eq!(SSL_OP_NO_TICKET, 0x4000);
        assert_eq!(SSL_OP_IGNORE_UNEXPECTED_EOF, 0x80);
        assert_eq!(SSL_OP_NO_COMPRESSION, 0x2_0000);
        // Above the 32 bits of a C `long`: `SSL_OP_BIT(n)` is a `uint64_t`.
        assert_eq!(SSL_OP_NO_TX_CERTIFICATE_COMPRESSION, 0x1_0000_0000);
        assert_eq!(SSL_OP_NO_RX_CERTIFICATE_COMPRESSION, 0x2_0000_0000);
    }
}
