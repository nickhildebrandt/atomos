// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gmp-mpfr-sys`: `src/gmp.rs`, `src/mpc.rs`, `src/mpfr.rs`; `rug`:
//! `src/ext/xmpc.rs`, `src/ext/xmpfr.rs`, `src/ext/xmpq.rs`, `src/ext/xmpz.rs`;
//! the preconditions and their tests are atomos's own, as decision 0131
//! records.
//!
//! The foreign calls into GNU GMP, MPFR and MPC, Debian's, and the only
//! module of this crate that may say `unsafe`: an exception CONTRIBUTING
//! §3 grants (decision 0131).
//!
//! The four types the crate hands out are the libraries' own structures
//! (`mpz_t`, `mpq_t`, `mpfr_t`, `mpc_t`), declared here with private fields:
//! only this module builds one, reads its fields and takes it apart. Every
//! function here makes the foreign calls of one operation, with its
//! arguments converted and its result turned into a value, and nothing
//! else: one call, or a few where a precondition is theirs together (a
//! value made and set, a text measured and written, a fraction's parts set
//! and then put in lowest terms). The decisions -- which function, which
//! precision, what a zero divisor or a text that is no number means -- are
//! in the safe modules beside it. No function here is `unsafe` to call:
//! what each foreign call needs is held by the types it takes, or asserted
//! before the call, and the module's preconditions are named once, below,
//! so that each `SAFETY:` comment says only which of them it relies on.
//! Each has a test that names it.
//!
//! - **MP-1** Each structure is declared as `gmp.h`, `mpfr.h` and `mpc.h`
//!   lay it out on Debian's 64-bit targets, where `long` and a limb
//!   (`mp_limb_t`, `unsigned long`) are 64 bits and `int` 32: `mpz_t` is
//!   `{int alloc; int size; limb *d}`, `mpq_t` two of them, numerator first,
//!   `mpfr_t` is `{long prec; int sign; long exp; limb *d}`, `mpc_t` two of
//!   them, real part first. Each function is declared as its header
//!   declares it, GMP's under the `__gmpz_` and `__gmpq_` names its macros
//!   give them. The libraries linked are `libgmp.so.10`, `libmpfr.so.6` and
//!   `libmpc.so.3`, whose sonames name exactly this ABI.
//! - **MP-2** A value handed to a library is initialised: only this module
//!   makes one, by the library's `init` call on storage it then owns, and
//!   clears it exactly once, when the value is dropped. A clone is a value
//!   of its own, initialised and then set. A rational and a complex number
//!   are cleared by their two members, each once -- what `mpq_clear` and
//!   `mpc_clear` do -- and have no clearing of their own, which would clear
//!   each member a second time.
//! - **MP-3** A precision handed to MPFR is within `MPFR_PREC_MIN` (1) and
//!   `MPFR_PREC_MAX`: a precision below one is taken as one, and a `u32`
//!   is far below `MPFR_PREC_MAX`, `LONG_MAX` less 256, and so are one
//!   more and twice one, an exact square's.
//! - **MP-4** A value written is the one `&mut` of it there is; where it is
//!   an operand too, the same pointer is passed for both, which every
//!   function used here allows (GMP manual 3.4, MPFR manual 4.3, MPC
//!   manual 5).
//! - **MP-5** No zero reaches a place GMP divides by -- a quotient's or a
//!   remainder's divisor, a rational's denominator, an inverse, a modulus,
//!   a factor removed -- where GMP would raise `SIGFPE`: the safe modules
//!   refuse it first, in their own words, and each function here that GMP
//!   divides in asserts it again (`nonzero`), so that no caller skips it.
//! - **MP-6** A text handed in is a `CString`, so it ends with its only
//!   NUL; a buffer a library writes a text into is allocated zero-filled at
//!   the size its manual asks -- `mpz_sizeinbase` plus two, MPFR's
//!   `max(n + 2, 7)` for `n` digits -- and read up to its first NUL, never
//!   beyond.
//! - **MP-7** `mpfr_get_exp` and `mpfr_get_ui` are asked only of what they
//!   are defined for: the first of a regular number (neither zero, nor an
//!   infinity, nor NaN), the second of a number that is not NaN.
//! - **MP-8** A value owns its limbs, which the library allocated with the
//!   C library's `malloc` and no other value shares, so a value may move to
//!   another thread and be read from several at once: MPFR keeps its flags,
//!   its exponent range and its caches per thread and shares no cache
//!   (Debian builds it so, which a thread's first float checks of the build
//!   and refuses to go on without), and nothing here reads or sets the
//!   flags. The caches -- the constants and the Bernoulli
//!   numbers MPFR computed once -- a thread leaves behind when it ends
//!   unless it frees them, as MPFR's manual says; a thread's first float
//!   marks it, and the mark frees them (`mpfr_free_cache2`) as the thread
//!   ends. A float made while the thread's own thread-locals are being
//!   destroyed finds no mark to set and is made all the same.
//! - **MP-9** A rational handed to GMP is canonical -- numerator and
//!   denominator without a common factor, the denominator positive -- as
//!   every function of `mpq` asks: one made of two integers is made so by
//!   `mpq_canonicalize`, and every other is made by a function that keeps
//!   it so.
//! - **MP-10** MPFR's exponent range is its default, `[1 - 2^30, 2^30 - 1]`,
//!   wherever a float is asked of: four functions here,
//!   [`float_of_power_of_two`], [`float_argument_of_complement`],
//!   [`float_in_widened_range`] and [`parts_in_widened_range`], widen it to
//!   MPFR's greatest for their own calls, as MPC's and MPFR's functions
//!   widen it around their loops, and a guard sets it back as each returns
//!   or unwinds; the range is the thread's own (MP-8), so no other thread
//!   sees it widened. Every float made beyond the default range is cleared
//!   before the range is set back, but the one each of the first two writes
//!   that outlives it, which lies within the default range, and the one
//!   result of `float_in_widened_range` and the two of
//!   `parts_in_widened_range`, which `mpfr_check_range` -- made by MPFR for
//!   that -- brings into the range at once; the computation each of the
//!   last two runs is a function, not a closure, so that no other float it
//!   makes outlives it, and `parts_in_widened_range`'s operands are `Copy`,
//!   borrowed floats of the default range at most.
//!
//! What no precondition can hold is said here, not hidden, each end as GMP
//! 6.3.0 makes it: where an integer would outgrow the sizes its structure
//! counts in (2^31 limbs, 2^37 bits), GMP raises `SIGFPE`, which ends the
//! process, and aborts only if that returns (`mpz/realloc.c`'s
//! `MPZ_OVERFLOW`, `errno.c`'s `__gmp_exception`); where memory runs out,
//! its default allocator prints a line and aborts (`memory.c`). Neither is
//! undefined behaviour. The crate's sized operations refuse a result past
//! `Integer::MOST_BITS` before the call; the size of an operand made
//! another way -- a text read, an operator's result -- and the memory it
//! takes are bounded by the caller that takes them from a person, as the
//! Calculator's budget does. Nor can a precondition hold a library's loop
//! to an end: MPC's inverse sine, the inverse cosine and both inverse
//! hyperbolic functions that call it, raise their working precision by
//! half on every round without end on the unit hyperbola, where the real
//! part of `1 - z^2` is exactly zero (`mpc_asin` in MPC 1.3.1 and 1.4.1),
//! until memory runs out -- so the safe module `hyperbola` takes those
//! operands before MPC is called.

// The one place this crate lifts the lint, and the reason §3 names this file.
#![expect(
    clippy::allow_attributes_without_reason,
    reason = "the one `allow(unsafe_code)` of CONTRIBUTING section 3 in this crate, worded as it words it and as its CI stage counts it"
)]
#![allow(unsafe_code)] // §3, decision 0131: the calls into GMP, MPFR and MPC, and nothing beyond them.

use std::cmp::Ordering;
use std::ffi::{CStr, CString, c_char, c_int, c_long, c_ulong};
use std::mem::MaybeUninit;
use std::ptr;

/// A limb, `mp_limb_t`: 64 bits on Debian's 64-bit targets (MP-1).
type Limb = c_ulong;

/// MPFR's rounding to the nearest, ties to even (`MPFR_RNDN`).
const NEAREST: c_int = 0;

/// MPFR's rounding toward zero (`MPFR_RNDZ`).
const TOWARD_ZERO: c_int = 1;

/// MPFR's rounding toward negative infinity (`MPFR_RNDD`).
const DOWNWARD: c_int = 3;

/// MPC's rounding of both parts to the nearest (`MPC_RNDNN`).
const NEAREST_BOTH: c_int = 0;

/// `mpfr_free_cache2`'s `MPFR_FREE_LOCAL_CACHE`: the calling thread's
/// caches alone.
const FREE_LOCAL_CACHE: c_int = 1;

/// An integer of any size: GMP's `mpz_t`, its limbs its own (MP-1, MP-8).
#[repr(C)]
pub struct Integer {
    allocated: c_int,
    size: c_int,
    limbs: *mut Limb,
}

/// An exact fraction, always in its lowest terms with a positive
/// denominator: GMP's `mpq_t` (MP-1, MP-9).
#[repr(C)]
pub struct Rational {
    numerator: Integer,
    denominator: Integer,
}

/// A binary floating-point number of a precision of its own, an infinity
/// or NaN: MPFR's `mpfr_t` (MP-1, MP-8).
#[repr(C)]
pub struct Float {
    precision: c_long,
    sign: c_int,
    exponent: c_long,
    limbs: *mut Limb,
}

/// A complex number of two floats: MPC's `mpc_t` (MP-1).
#[repr(C)]
pub struct Complex {
    real: Float,
    imaginary: Float,
}

// SAFETY: MP-8 -- each value owns its limbs alone, and the libraries keep
// no state of a value anywhere but in it.
unsafe impl Send for Integer {}
// SAFETY: MP-8 -- a shared value is only read, through `*const` arguments.
unsafe impl Sync for Integer {}
// SAFETY: MP-8, as for Integer: two integers, owned alike.
unsafe impl Send for Rational {}
// SAFETY: MP-8, as for Integer.
unsafe impl Sync for Rational {}
// SAFETY: MP-8 -- each value owns its limbs alone; MPFR keeps its flags and
// caches per thread.
unsafe impl Send for Float {}
// SAFETY: MP-8 -- a shared value is only read, through `*const` arguments.
unsafe impl Sync for Float {}
// SAFETY: MP-8, as for Float: two floats, owned alike.
unsafe impl Send for Complex {}
// SAFETY: MP-8, as for Float.
unsafe impl Sync for Complex {}

// SAFETY: MP-1, the declarations as gmp.h, mpfr.h and mpc.h give them for
// Debian's 64-bit targets.
#[link(name = "gmp")]
// SAFETY: MP-1, as gmp.h declares them for Debian's amd64.
unsafe extern "C" {
    #[link_name = "__gmpz_init"]
    fn mpz_init(integer: *mut Integer);
    #[link_name = "__gmpz_init_set"]
    fn mpz_init_set(integer: *mut Integer, source: *const Integer);
    #[link_name = "__gmpz_clear"]
    fn mpz_clear(integer: *mut Integer);
    #[link_name = "__gmpz_set_si"]
    fn mpz_set_si(integer: *mut Integer, value: c_long);
    #[link_name = "__gmpz_set_ui"]
    fn mpz_set_ui(integer: *mut Integer, value: c_ulong);
    #[link_name = "__gmpz_import"]
    fn mpz_import(
        integer: *mut Integer,
        count: usize,
        order: c_int,
        size: usize,
        endian: c_int,
        nails: usize,
        words: *const Limb,
    );
    #[link_name = "__gmpz_set_str"]
    fn mpz_set_str(integer: *mut Integer, text: *const c_char, base: c_int) -> c_int;
    #[link_name = "__gmpz_get_str"]
    fn mpz_get_str(text: *mut c_char, base: c_int, integer: *const Integer) -> *mut c_char;
    #[link_name = "__gmpz_sizeinbase"]
    fn mpz_sizeinbase(integer: *const Integer, base: c_int) -> usize;
    #[link_name = "__gmpz_fits_slong_p"]
    fn mpz_fits_slong_p(integer: *const Integer) -> c_int;
    #[link_name = "__gmpz_fits_ulong_p"]
    fn mpz_fits_ulong_p(integer: *const Integer) -> c_int;
    #[link_name = "__gmpz_get_si"]
    fn mpz_get_si(integer: *const Integer) -> c_long;
    #[link_name = "__gmpz_get_ui"]
    fn mpz_get_ui(integer: *const Integer) -> c_ulong;
    #[link_name = "__gmpz_cmp"]
    fn mpz_cmp(left: *const Integer, right: *const Integer) -> c_int;
    #[link_name = "__gmpz_cmp_si"]
    fn mpz_cmp_si(left: *const Integer, right: c_long) -> c_int;
    #[link_name = "__gmpz_add"]
    fn mpz_add(target: *mut Integer, left: *const Integer, right: *const Integer);
    #[link_name = "__gmpz_sub"]
    fn mpz_sub(target: *mut Integer, left: *const Integer, right: *const Integer);
    #[link_name = "__gmpz_mul"]
    fn mpz_mul(target: *mut Integer, left: *const Integer, right: *const Integer);
    #[link_name = "__gmpz_tdiv_q"]
    fn mpz_tdiv_q(target: *mut Integer, dividend: *const Integer, divisor: *const Integer);
    #[link_name = "__gmpz_tdiv_r"]
    fn mpz_tdiv_r(target: *mut Integer, dividend: *const Integer, divisor: *const Integer);
    #[link_name = "__gmpz_and"]
    fn mpz_and(target: *mut Integer, left: *const Integer, right: *const Integer);
    #[link_name = "__gmpz_ior"]
    fn mpz_ior(target: *mut Integer, left: *const Integer, right: *const Integer);
    #[link_name = "__gmpz_xor"]
    fn mpz_xor(target: *mut Integer, left: *const Integer, right: *const Integer);
    #[link_name = "__gmpz_mul_2exp"]
    fn mpz_mul_2exp(target: *mut Integer, source: *const Integer, bits: c_ulong);
    #[link_name = "__gmpz_neg"]
    fn mpz_neg(target: *mut Integer, source: *const Integer);
    #[link_name = "__gmpz_abs"]
    fn mpz_abs(target: *mut Integer, source: *const Integer);
    #[link_name = "__gmpz_gcd"]
    fn mpz_gcd(target: *mut Integer, left: *const Integer, right: *const Integer);
    #[link_name = "__gmpz_lcm"]
    fn mpz_lcm(target: *mut Integer, left: *const Integer, right: *const Integer);
    #[link_name = "__gmpz_pow_ui"]
    fn mpz_pow_ui(target: *mut Integer, base: *const Integer, exponent: c_ulong);
    #[link_name = "__gmpz_ui_pow_ui"]
    fn mpz_ui_pow_ui(target: *mut Integer, base: c_ulong, exponent: c_ulong);
    #[link_name = "__gmpz_bin_ui"]
    fn mpz_bin_ui(target: *mut Integer, total: *const Integer, chosen: c_ulong);
    #[link_name = "__gmpz_fac_ui"]
    fn mpz_fac_ui(target: *mut Integer, value: c_ulong);
    #[link_name = "__gmpz_invert"]
    fn mpz_invert(target: *mut Integer, value: *const Integer, modulus: *const Integer) -> c_int;
    #[link_name = "__gmpz_powm"]
    fn mpz_powm(
        target: *mut Integer,
        base: *const Integer,
        exponent: *const Integer,
        modulus: *const Integer,
    );
    #[link_name = "__gmpz_probab_prime_p"]
    fn mpz_probab_prime_p(integer: *const Integer, rounds: c_int) -> c_int;
    #[link_name = "__gmpz_remove"]
    fn mpz_remove(target: *mut Integer, source: *const Integer, factor: *const Integer) -> c_ulong;

    #[link_name = "__gmpq_init"]
    fn mpq_init(rational: *mut Rational);
    #[link_name = "__gmpq_set"]
    fn mpq_set(target: *mut Rational, source: *const Rational);
    #[link_name = "__gmpq_set_z"]
    fn mpq_set_z(target: *mut Rational, source: *const Integer);
    #[link_name = "__gmpq_set_num"]
    fn mpq_set_num(target: *mut Rational, numerator: *const Integer);
    #[link_name = "__gmpq_set_den"]
    fn mpq_set_den(target: *mut Rational, denominator: *const Integer);
    #[link_name = "__gmpq_canonicalize"]
    fn mpq_canonicalize(rational: *mut Rational);
    #[link_name = "__gmpq_cmp"]
    fn mpq_cmp(left: *const Rational, right: *const Rational) -> c_int;
    #[link_name = "__gmpq_add"]
    fn mpq_add(target: *mut Rational, left: *const Rational, right: *const Rational);
    #[link_name = "__gmpq_sub"]
    fn mpq_sub(target: *mut Rational, left: *const Rational, right: *const Rational);
    #[link_name = "__gmpq_mul"]
    fn mpq_mul(target: *mut Rational, left: *const Rational, right: *const Rational);
    #[link_name = "__gmpq_div"]
    fn mpq_div(target: *mut Rational, dividend: *const Rational, divisor: *const Rational);
    #[link_name = "__gmpq_neg"]
    fn mpq_neg(target: *mut Rational, source: *const Rational);
    #[link_name = "__gmpq_inv"]
    fn mpq_inv(target: *mut Rational, source: *const Rational);
}

// SAFETY: MP-1, the declarations as mpfr.h gives them.
#[link(name = "mpfr")]
// SAFETY: MP-1, as mpfr.h declares them for Debian's amd64.
unsafe extern "C" {
    fn mpfr_buildopt_tls_p() -> c_int;
    fn mpfr_buildopt_sharedcache_p() -> c_int;
    fn mpfr_free_cache2(way: c_int);
    fn mpfr_init2(float: *mut Float, precision: c_long);
    fn mpfr_clear(float: *mut Float);
    fn mpfr_set(target: *mut Float, source: *const Float, rounding: c_int) -> c_int;
    fn mpfr_set_si(target: *mut Float, value: c_long, rounding: c_int) -> c_int;
    fn mpfr_set_ui(target: *mut Float, value: c_ulong, rounding: c_int) -> c_int;
    fn mpfr_set_d(target: *mut Float, value: f64, rounding: c_int) -> c_int;
    fn mpfr_set_flt(target: *mut Float, value: f32, rounding: c_int) -> c_int;
    fn mpfr_set_z(target: *mut Float, value: *const Integer, rounding: c_int) -> c_int;
    fn mpfr_set_q(target: *mut Float, value: *const Rational, rounding: c_int) -> c_int;
    fn mpfr_set_ui_2exp(
        target: *mut Float,
        value: c_ulong,
        exponent: c_long,
        rounding: c_int,
    ) -> c_int;
    fn mpfr_const_pi(target: *mut Float, rounding: c_int) -> c_int;
    fn mpfr_set_inf(target: *mut Float, sign: c_int);
    fn mpfr_get_emin() -> c_long;
    fn mpfr_get_emax() -> c_long;
    fn mpfr_set_emin(exponent: c_long) -> c_int;
    fn mpfr_set_emax(exponent: c_long) -> c_int;
    fn mpfr_get_emin_min() -> c_long;
    fn mpfr_get_emax_max() -> c_long;
    fn mpfr_strtofr(
        target: *mut Float,
        text: *const c_char,
        end: *mut *mut c_char,
        base: c_int,
        rounding: c_int,
    ) -> c_int;
    fn mpfr_get_str_ndigits(base: c_int, precision: c_long) -> usize;
    fn mpfr_get_str(
        text: *mut c_char,
        exponent: *mut c_long,
        base: c_int,
        digits: usize,
        float: *const Float,
        rounding: c_int,
    ) -> *mut c_char;
    fn mpfr_get_d(float: *const Float, rounding: c_int) -> f64;
    fn mpfr_get_flt(float: *const Float, rounding: c_int) -> f32;
    fn mpfr_get_z(target: *mut Integer, float: *const Float, rounding: c_int) -> c_int;
    fn mpfr_get_ui(float: *const Float, rounding: c_int) -> c_ulong;
    fn mpfr_get_exp(float: *const Float) -> c_long;
    fn mpfr_regular_p(float: *const Float) -> c_int;
    fn mpfr_zero_p(float: *const Float) -> c_int;
    fn mpfr_number_p(float: *const Float) -> c_int;
    fn mpfr_nan_p(float: *const Float) -> c_int;
    fn mpfr_integer_p(float: *const Float) -> c_int;
    fn mpfr_signbit(float: *const Float) -> c_int;
    fn mpfr_unordered_p(left: *const Float, right: *const Float) -> c_int;
    fn mpfr_cmp(left: *const Float, right: *const Float) -> c_int;
    fn mpfr_can_round(
        approximation: *const Float,
        error: c_long,
        approximated: c_int,
        wanted: c_int,
        precision: c_long,
    ) -> c_int;
    fn mpfr_abs(target: *mut Float, source: *const Float, rounding: c_int) -> c_int;
    fn mpfr_neg(target: *mut Float, source: *const Float, rounding: c_int) -> c_int;
    fn mpfr_sqrt(target: *mut Float, source: *const Float, rounding: c_int) -> c_int;
    fn mpfr_rootn_ui(
        target: *mut Float,
        source: *const Float,
        degree: c_ulong,
        rounding: c_int,
    ) -> c_int;
    fn mpfr_exp(target: *mut Float, source: *const Float, rounding: c_int) -> c_int;
    fn mpfr_log(target: *mut Float, source: *const Float, rounding: c_int) -> c_int;
    fn mpfr_log2(target: *mut Float, source: *const Float, rounding: c_int) -> c_int;
    fn mpfr_log10(target: *mut Float, source: *const Float, rounding: c_int) -> c_int;
    fn mpfr_log1p(target: *mut Float, source: *const Float, rounding: c_int) -> c_int;
    fn mpfr_sin(target: *mut Float, source: *const Float, rounding: c_int) -> c_int;
    fn mpfr_cos(target: *mut Float, source: *const Float, rounding: c_int) -> c_int;
    fn mpfr_acos(target: *mut Float, source: *const Float, rounding: c_int) -> c_int;
    fn mpfr_acosh(target: *mut Float, source: *const Float, rounding: c_int) -> c_int;
    fn mpfr_gamma(target: *mut Float, source: *const Float, rounding: c_int) -> c_int;
    fn mpfr_lgamma(
        target: *mut Float,
        sign: *mut c_int,
        source: *const Float,
        rounding: c_int,
    ) -> c_int;
    fn mpfr_rint_floor(target: *mut Float, source: *const Float, rounding: c_int) -> c_int;
    fn mpfr_rint_ceil(target: *mut Float, source: *const Float, rounding: c_int) -> c_int;
    fn mpfr_rint_round(target: *mut Float, source: *const Float, rounding: c_int) -> c_int;
    fn mpfr_rint_trunc(target: *mut Float, source: *const Float, rounding: c_int) -> c_int;
    fn mpfr_frac(target: *mut Float, source: *const Float, rounding: c_int) -> c_int;
    fn mpfr_add(
        target: *mut Float,
        left: *const Float,
        right: *const Float,
        rounding: c_int,
    ) -> c_int;
    fn mpfr_sub(
        target: *mut Float,
        left: *const Float,
        right: *const Float,
        rounding: c_int,
    ) -> c_int;
    fn mpfr_mul(
        target: *mut Float,
        left: *const Float,
        right: *const Float,
        rounding: c_int,
    ) -> c_int;
    fn mpfr_div(
        target: *mut Float,
        left: *const Float,
        right: *const Float,
        rounding: c_int,
    ) -> c_int;
    fn mpfr_pow(
        target: *mut Float,
        base: *const Float,
        exponent: *const Float,
        rounding: c_int,
    ) -> c_int;
    fn mpfr_pow_si(
        target: *mut Float,
        base: *const Float,
        exponent: c_long,
        rounding: c_int,
    ) -> c_int;
    fn mpfr_mul_2si(
        target: *mut Float,
        source: *const Float,
        exponent: c_long,
        rounding: c_int,
    ) -> c_int;
    fn mpfr_sqr(target: *mut Float, source: *const Float, rounding: c_int) -> c_int;
    fn mpfr_sum(
        target: *mut Float,
        terms: *const *mut Float,
        count: c_ulong,
        rounding: c_int,
    ) -> c_int;
    fn mpfr_atan2(
        target: *mut Float,
        ordinate: *const Float,
        abscissa: *const Float,
        rounding: c_int,
    ) -> c_int;
    fn mpfr_fmma(
        target: *mut Float,
        first: *const Float,
        second: *const Float,
        third: *const Float,
        fourth: *const Float,
        rounding: c_int,
    ) -> c_int;
    fn mpfr_check_range(float: *mut Float, ternary: c_int, rounding: c_int) -> c_int;
}

// SAFETY: MP-1, the declarations as mpc.h gives them; `mpc_ptr` is a
// pointer to the two floats.
#[link(name = "mpc")]
// SAFETY: MP-1, as mpc.h declares them for Debian's amd64.
unsafe extern "C" {
    fn mpc_neg(target: *mut Complex, source: *const Complex, rounding: c_int) -> c_int;
    fn mpc_conj(target: *mut Complex, source: *const Complex, rounding: c_int) -> c_int;
    fn mpc_abs(target: *mut Float, source: *const Complex, rounding: c_int) -> c_int;
    fn mpc_arg(target: *mut Float, source: *const Complex, rounding: c_int) -> c_int;
    fn mpc_log(target: *mut Complex, source: *const Complex, rounding: c_int) -> c_int;
    fn mpc_exp(target: *mut Complex, source: *const Complex, rounding: c_int) -> c_int;
    fn mpc_sin(target: *mut Complex, source: *const Complex, rounding: c_int) -> c_int;
    fn mpc_cos(target: *mut Complex, source: *const Complex, rounding: c_int) -> c_int;
    fn mpc_tan(target: *mut Complex, source: *const Complex, rounding: c_int) -> c_int;
    fn mpc_asin(target: *mut Complex, source: *const Complex, rounding: c_int) -> c_int;
    fn mpc_acos(target: *mut Complex, source: *const Complex, rounding: c_int) -> c_int;
    fn mpc_atan(target: *mut Complex, source: *const Complex, rounding: c_int) -> c_int;
    fn mpc_sinh(target: *mut Complex, source: *const Complex, rounding: c_int) -> c_int;
    fn mpc_cosh(target: *mut Complex, source: *const Complex, rounding: c_int) -> c_int;
    fn mpc_tanh(target: *mut Complex, source: *const Complex, rounding: c_int) -> c_int;
    fn mpc_asinh(target: *mut Complex, source: *const Complex, rounding: c_int) -> c_int;
    fn mpc_acosh(target: *mut Complex, source: *const Complex, rounding: c_int) -> c_int;
    fn mpc_atanh(target: *mut Complex, source: *const Complex, rounding: c_int) -> c_int;
    fn mpc_add(
        target: *mut Complex,
        left: *const Complex,
        right: *const Complex,
        rounding: c_int,
    ) -> c_int;
    fn mpc_sub(
        target: *mut Complex,
        left: *const Complex,
        right: *const Complex,
        rounding: c_int,
    ) -> c_int;
    fn mpc_mul(
        target: *mut Complex,
        left: *const Complex,
        right: *const Complex,
        rounding: c_int,
    ) -> c_int;
    fn mpc_div(
        target: *mut Complex,
        left: *const Complex,
        right: *const Complex,
        rounding: c_int,
    ) -> c_int;
    fn mpc_pow(
        target: *mut Complex,
        base: *const Complex,
        exponent: *const Complex,
        rounding: c_int,
    ) -> c_int;
    fn mpc_mul_si(
        target: *mut Complex,
        left: *const Complex,
        right: c_long,
        rounding: c_int,
    ) -> c_int;
    fn mpc_mul_fr(
        target: *mut Complex,
        left: *const Complex,
        right: *const Float,
        rounding: c_int,
    ) -> c_int;
    fn mpc_div_ui(
        target: *mut Complex,
        left: *const Complex,
        right: c_ulong,
        rounding: c_int,
    ) -> c_int;
    fn mpc_pow_si(
        target: *mut Complex,
        base: *const Complex,
        exponent: c_long,
        rounding: c_int,
    ) -> c_int;
    fn mpc_pow_fr(
        target: *mut Complex,
        base: *const Complex,
        exponent: *const Float,
        rounding: c_int,
    ) -> c_int;
}

/// The signature of `mpz_add` and its kin: a target and two operands.
// SAFETY: MP-1, as the headers declare each function of the kind.
type IntegerBinary = unsafe extern "C" fn(*mut Integer, *const Integer, *const Integer);

/// The signature of `mpq_add` and its kin: a target and two operands.
// SAFETY: MP-1, as the headers declare each function of the kind.
type RationalBinary = unsafe extern "C" fn(*mut Rational, *const Rational, *const Rational);

/// The signature of `mpfr_zero_p` and its kin: a property of one float.
// SAFETY: MP-1, as the headers declare each function of the kind.
type FloatPredicate = unsafe extern "C" fn(*const Float) -> c_int;

/// The signature of `mpfr_sqrt` and its kin: a target, an operand and a rounding.
// SAFETY: MP-1, as the headers declare each function of the kind.
type FloatUnary = unsafe extern "C" fn(*mut Float, *const Float, c_int) -> c_int;

/// The signature of `mpfr_add` and its kin: a target, two operands and a rounding.
// SAFETY: MP-1, as the headers declare each function of the kind.
type FloatBinary = unsafe extern "C" fn(*mut Float, *const Float, *const Float, c_int) -> c_int;

/// The signature of `mpc_sin` and its kin: a target, an operand and a rounding.
// SAFETY: MP-1, as the headers declare each function of the kind.
type ComplexUnary = unsafe extern "C" fn(*mut Complex, *const Complex, c_int) -> c_int;

/// The signature of `mpc_abs` and `mpc_arg`: a real target, an operand and a rounding.
// SAFETY: MP-1, as the headers declare each function of the kind.
type ComplexMeasured = unsafe extern "C" fn(*mut Float, *const Complex, c_int) -> c_int;

/// A buffer of `length` NUL bytes a library writes a text into, and the
/// text up to its first NUL (MP-6).
///
/// The libraries write ASCII alone -- digits, letters, a sign, `@` --
/// which is UTF-8, so the buffer becomes the text without a copy and
/// without a check a byte at a time (measurement 0119); were a library to
/// write anything else, the text would be empty, which no reader takes for
/// a number.
fn written(length: usize, write: impl FnOnce(*mut c_char)) -> String {
    let mut buffer = vec![0u8; length];
    write(buffer.as_mut_ptr().cast());
    let end = CStr::from_bytes_until_nul(&buffer).map_or(length, CStr::count_bytes);
    buffer.truncate(end);
    String::from_utf8(buffer).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Integers.
// ---------------------------------------------------------------------------

impl Integer {
    /// Zero (`mpz_init`).
    pub(crate) fn zero() -> Self {
        let mut integer = MaybeUninit::<Self>::uninit();
        // SAFETY: MP-2 -- `mpz_init` initialises the storage it is handed,
        // which is this value's alone until it is returned.
        unsafe { mpz_init(integer.as_mut_ptr()) };
        // SAFETY: MP-2 -- initialised by `mpz_init` just above.
        unsafe { integer.assume_init() }
    }

    /// The number of limbs and the sign, `_mp_size`: what `mpz_sgn`, a
    /// macro of gmp.h, reads.
    pub(crate) fn signed_size(&self) -> c_int {
        self.size
    }
}

impl Drop for Integer {
    fn drop(&mut self) {
        // SAFETY: MP-2 -- initialised by this module, cleared once, here.
        unsafe { mpz_clear(self) }
    }
}

impl Clone for Integer {
    fn clone(&self) -> Self {
        let mut integer = MaybeUninit::<Self>::uninit();
        // SAFETY: MP-2 -- `mpz_init_set` initialises the new storage from an
        // initialised source.
        unsafe { mpz_init_set(integer.as_mut_ptr(), self) };
        // SAFETY: MP-2 -- initialised by `mpz_init_set` just above.
        unsafe { integer.assume_init() }
    }
}

/// `target = value` (`mpz_set_si`).
pub(crate) fn integer_set_signed(target: &mut Integer, value: i64) {
    // SAFETY: MP-2, MP-4.
    unsafe { mpz_set_si(target, value) }
}

/// `target = value` (`mpz_set_ui`).
pub(crate) fn integer_set_unsigned(target: &mut Integer, value: u64) {
    // SAFETY: MP-2, MP-4.
    unsafe { mpz_set_ui(target, value) }
}

/// `target` = the natural number whose limbs, least significant first, are
/// `words` (`mpz_import`).
pub(crate) fn integer_set_limbs(target: &mut Integer, words: &[u64]) {
    // SAFETY: MP-2, MP-4; `words` holds `words.len()` limbs of eight bytes
    // in the machine's order, least significant first (`order` -1, `endian`
    // 0, no nails), which `mpz_import` reads and no more.
    unsafe { mpz_import(target, words.len(), -1, 8, 0, 0, words.as_ptr()) }
}

/// `target` = the integer `text` writes in `radix`, which the safe module
/// checked to be a sign and digits of the radix alone; whether GMP read it.
pub(crate) fn integer_read(target: &mut Integer, text: &CString, radix: u8) -> bool {
    // SAFETY: MP-2, MP-4, MP-6; the radix is within 2 to 36, which the
    // safe module checked.
    unsafe { mpz_set_str(target, text.as_ptr(), c_int::from(radix)) == 0 }
}

/// The digits of `integer` in `radix` (2 to 36), a minus before them where
/// it is negative, lowercase (`mpz_sizeinbase`, then `mpz_get_str`).
pub(crate) fn integer_text(integer: &Integer, radix: u8) -> String {
    let digits = integer_digits(integer, radix);
    written(digits + 2, |buffer| {
        // SAFETY: MP-2, MP-6 -- the buffer holds `mpz_sizeinbase + 2` bytes,
        // room for the digits, a minus and the NUL; the radix is within 2 to
        // 36, which the safe module checked.
        unsafe { mpz_get_str(buffer, c_int::from(radix), integer) };
    })
}

/// How many digits of `radix` the magnitude takes, one for zero
/// (`mpz_sizeinbase`).
pub(crate) fn integer_digits(integer: &Integer, radix: u8) -> usize {
    // SAFETY: MP-2; the radix is within 2 to 36, which the safe module
    // checked.
    unsafe { mpz_sizeinbase(integer, c_int::from(radix)) }
}

/// The value, if it fits an `i64` (`mpz_fits_slong_p`, then `mpz_get_si`).
pub(crate) fn integer_to_signed(integer: &Integer) -> Option<i64> {
    // SAFETY: MP-2.
    let fits = unsafe { mpz_fits_slong_p(integer) } != 0;
    // SAFETY: MP-2; read only where it fits, so nothing is cut.
    fits.then(|| unsafe { mpz_get_si(integer) })
}

/// The value, if it fits a `u64` (`mpz_fits_ulong_p`, then `mpz_get_ui`).
pub(crate) fn integer_to_unsigned(integer: &Integer) -> Option<u64> {
    // SAFETY: MP-2.
    let fits = unsafe { mpz_fits_ulong_p(integer) } != 0;
    // SAFETY: MP-2; read only where it fits, so nothing is cut.
    fits.then(|| unsafe { mpz_get_ui(integer) })
}

/// The order of two integers (`mpz_cmp`).
pub(crate) fn integer_compare(left: &Integer, right: &Integer) -> Ordering {
    // SAFETY: MP-2.
    unsafe { mpz_cmp(left, right) }.cmp(&0)
}

/// The order of an integer and an `i64` (`mpz_cmp_si`).
pub(crate) fn integer_compare_signed(left: &Integer, right: i64) -> Ordering {
    // SAFETY: MP-2.
    unsafe { mpz_cmp_si(left, right) }.cmp(&0)
}

/// An operation of two integers that GMP does not divide in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IntegerOperation {
    /// `mpz_add`.
    Sum,
    /// `mpz_sub`.
    Difference,
    /// `mpz_mul`.
    Product,
    /// `mpz_and`, on two's complement.
    And,
    /// `mpz_ior`, on two's complement.
    Or,
    /// `mpz_xor`, on two's complement.
    ExclusiveOr,
    /// `mpz_gcd`, never negative.
    GreatestCommonDivisor,
    /// `mpz_lcm`, never negative.
    LeastCommonMultiple,
}

/// The function of an operation.
fn integer_operation(operation: IntegerOperation) -> IntegerBinary {
    match operation {
        IntegerOperation::Sum => mpz_add,
        IntegerOperation::Difference => mpz_sub,
        IntegerOperation::Product => mpz_mul,
        IntegerOperation::And => mpz_and,
        IntegerOperation::Or => mpz_ior,
        IntegerOperation::ExclusiveOr => mpz_xor,
        IntegerOperation::GreatestCommonDivisor => mpz_gcd,
        IntegerOperation::LeastCommonMultiple => mpz_lcm,
    }
}

/// `target = left (operation) right`.
pub(crate) fn integer_combine(
    target: &mut Integer,
    left: &Integer,
    operation: IntegerOperation,
    right: &Integer,
) {
    let function = integer_operation(operation);
    // SAFETY: MP-2, MP-4; none of these divides.
    unsafe { function(target, left, right) }
}

/// `target = left (operation) right` in place.
pub(crate) fn integer_combine_in_place(
    target: &mut Integer,
    operation: IntegerOperation,
    right: &Integer,
) {
    let target: *mut Integer = target;
    let function = integer_operation(operation);
    // SAFETY: MP-2, MP-4 -- the target is its own left operand, one
    // pointer for both.
    unsafe { function(target, target, right) }
}

/// A divisor GMP is handed, refused where it is zero, which GMP would
/// answer with `SIGFPE` (MP-5).
fn nonzero(integer: &Integer) -> &Integer {
    assert!(integer.size != 0, "a zero divisor never reaches GMP (MP-5)");
    integer
}

/// `target = dividend / divisor`, rounded toward zero (`mpz_tdiv_q`); the
/// divisor is not zero.
pub(crate) fn integer_quotient(target: &mut Integer, dividend: &Integer, divisor: &Integer) {
    let divisor = nonzero(divisor);
    // SAFETY: MP-2, MP-4, MP-5 -- `nonzero` refused a zero divisor.
    unsafe { mpz_tdiv_q(target, dividend, divisor) }
}

/// `target = dividend - divisor * (dividend / divisor)`, of the dividend's
/// sign (`mpz_tdiv_r`); the divisor is not zero.
pub(crate) fn integer_remainder(target: &mut Integer, dividend: &Integer, divisor: &Integer) {
    let divisor = nonzero(divisor);
    // SAFETY: MP-2, MP-4, MP-5 -- `nonzero` refused a zero divisor.
    unsafe { mpz_tdiv_r(target, dividend, divisor) }
}

/// `target = source * 2^bits` (`mpz_mul_2exp`).
pub(crate) fn integer_shift_left(target: &mut Integer, source: &Integer, bits: u32) {
    // SAFETY: MP-2, MP-4.
    unsafe { mpz_mul_2exp(target, source, c_ulong::from(bits)) }
}

/// `target = -source` (`mpz_neg`).
pub(crate) fn integer_negate(target: &mut Integer) {
    let target: *mut Integer = target;
    // SAFETY: MP-2, MP-4 -- in place, one pointer for both.
    unsafe { mpz_neg(target, target) }
}

/// `target = |target|` (`mpz_abs`).
pub(crate) fn integer_absolute(target: &mut Integer) {
    let target: *mut Integer = target;
    // SAFETY: MP-2, MP-4 -- in place, one pointer for both.
    unsafe { mpz_abs(target, target) }
}

/// `target = base^exponent` (`mpz_pow_ui`).
pub(crate) fn integer_power(target: &mut Integer, base: &Integer, exponent: u32) {
    // SAFETY: MP-2, MP-4.
    unsafe { mpz_pow_ui(target, base, c_ulong::from(exponent)) }
}

/// `target = base^exponent` of two naturals (`mpz_ui_pow_ui`).
pub(crate) fn integer_natural_power(target: &mut Integer, base: u32, exponent: u32) {
    // SAFETY: MP-2, MP-4.
    unsafe { mpz_ui_pow_ui(target, c_ulong::from(base), c_ulong::from(exponent)) }
}

/// `target` = the binomial coefficient `total` over `chosen` (`mpz_bin_ui`).
pub(crate) fn integer_binomial(target: &mut Integer, total: &Integer, chosen: u32) {
    // SAFETY: MP-2, MP-4.
    unsafe { mpz_bin_ui(target, total, c_ulong::from(chosen)) }
}

/// `target = value!` (`mpz_fac_ui`).
pub(crate) fn integer_factorial(target: &mut Integer, value: u32) {
    // SAFETY: MP-2, MP-4.
    unsafe { mpz_fac_ui(target, c_ulong::from(value)) }
}

/// `target` = the inverse of `value` modulo `modulus`, if there is one
/// (`mpz_invert`); the modulus is not zero.
pub(crate) fn integer_inverse(target: &mut Integer, value: &Integer, modulus: &Integer) -> bool {
    let modulus = nonzero(modulus);
    // SAFETY: MP-2, MP-4, MP-5 -- `nonzero` refused a zero modulus.
    unsafe { mpz_invert(target, value, modulus) != 0 }
}

/// `target = base^exponent mod modulus`, not negative (`mpz_powm`); the
/// exponent is not negative and the modulus not zero.
pub(crate) fn integer_power_modulo(
    target: &mut Integer,
    base: &Integer,
    exponent: &Integer,
    modulus: &Integer,
) {
    let modulus = nonzero(modulus);
    // SAFETY: MP-2, MP-4, MP-5 -- `nonzero` refused a zero modulus, and
    // the safe module turned a negative exponent into an inverse's power
    // first, so GMP inverts nothing.
    unsafe { mpz_powm(target, base, exponent, modulus) }
}

/// GMP's primality test of `rounds` rounds (`mpz_probab_prime_p`): 0
/// composite, 1 probably prime, 2 prime.
pub(crate) fn integer_primality(integer: &Integer, rounds: u32) -> c_int {
    // SAFETY: MP-2.
    unsafe { mpz_probab_prime_p(integer, c_int::try_from(rounds).unwrap_or(c_int::MAX)) }
}

/// Every factor `factor` divided out of `target`, and how many there were
/// (`mpz_remove`); the factor is not zero.
pub(crate) fn integer_remove(target: &mut Integer, factor: &Integer) -> u64 {
    let factor = nonzero(factor);
    let target: *mut Integer = target;
    // SAFETY: MP-2, MP-4, MP-5 -- in place, one pointer for both; `nonzero`
    // refused a zero factor.
    unsafe { mpz_remove(target, target, factor) }
}

// ---------------------------------------------------------------------------
// Rationals.
// ---------------------------------------------------------------------------

impl Rational {
    /// Zero, `0/1` (`mpq_init`).
    pub(crate) fn zero() -> Self {
        let mut rational = MaybeUninit::<Self>::uninit();
        // SAFETY: MP-2, MP-9 -- `mpq_init` initialises the storage to 0/1.
        unsafe { mpq_init(rational.as_mut_ptr()) };
        // SAFETY: MP-2 -- initialised by `mpq_init` just above.
        unsafe { rational.assume_init() }
    }

    /// The numerator, of the fraction's sign: `mpq_numref`, a macro of
    /// gmp.h, the first member.
    #[must_use]
    pub const fn numerator(&self) -> &Integer {
        &self.numerator
    }

    /// The denominator, always positive: `mpq_denref`, the second member.
    #[must_use]
    pub const fn denominator(&self) -> &Integer {
        &self.denominator
    }
}

impl Clone for Rational {
    fn clone(&self) -> Self {
        let mut rational = Self::zero();
        // SAFETY: MP-2, MP-4, MP-9.
        unsafe { mpq_set(&raw mut rational, self) };
        rational
    }
}

/// `target = value` (`mpq_set_z`).
pub(crate) fn rational_set_integer(target: &mut Rational, value: &Integer) {
    // SAFETY: MP-2, MP-4, MP-9 -- an integer over one is canonical.
    unsafe { mpq_set_z(target, value) }
}

/// `target = numerator / denominator` in its lowest terms (`mpq_set_num`,
/// `mpq_set_den`, then `mpq_canonicalize`); the denominator is not zero.
pub(crate) fn rational_set_fraction(
    target: &mut Rational,
    numerator: &Integer,
    denominator: &Integer,
) {
    let denominator = nonzero(denominator);
    let target: *mut Rational = target;
    // The three calls are one: the pair is not canonical until the last,
    // and nothing reads it between.
    // SAFETY: MP-2, MP-4 -- an initialised target written, an initialised
    // numerator read.
    unsafe { mpq_set_num(target, numerator) };
    // SAFETY: MP-2, MP-4, MP-5 -- as the numerator's; `nonzero` refused a
    // zero denominator.
    unsafe { mpq_set_den(target, denominator) };
    // SAFETY: MP-2, MP-9 -- the pair made canonical; its denominator is not
    // zero (`nonzero`), which `mpq_canonicalize` would divide by.
    unsafe { mpq_canonicalize(target) };
}

/// `source^exponent`, the powers of its parts (`mpz_pow_ui`), not
/// canonicalised again: the powers of two integers without a common factor
/// have none either, a positive denominator's power is positive, and zero,
/// 0/1, stays 0/1 (MP-9). None where a part's power is none.
pub(crate) fn rational_power(source: &Rational, exponent: u32) -> Option<Rational> {
    Some(Rational {
        numerator: source.numerator.power(exponent)?,
        denominator: source.denominator.power(exponent)?,
    })
}

/// The order of two rationals (`mpq_cmp`).
pub(crate) fn rational_compare(left: &Rational, right: &Rational) -> Ordering {
    // SAFETY: MP-2, MP-9.
    unsafe { mpq_cmp(left, right) }.cmp(&0)
}

/// An operation of two rationals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RationalOperation {
    /// `mpq_add`.
    Sum,
    /// `mpq_sub`.
    Difference,
    /// `mpq_mul`.
    Product,
    /// `mpq_div`: the divisor is not zero (MP-5).
    Quotient,
}

/// The function of an operation.
fn rational_operation(operation: RationalOperation) -> RationalBinary {
    match operation {
        RationalOperation::Sum => mpq_add,
        RationalOperation::Difference => mpq_sub,
        RationalOperation::Product => mpq_mul,
        RationalOperation::Quotient => mpq_div,
    }
}

/// `target = left (operation) right`.
pub(crate) fn rational_combine(
    target: &mut Rational,
    left: &Rational,
    operation: RationalOperation,
    right: &Rational,
) {
    let function = rational_operation(operation);
    if operation == RationalOperation::Quotient {
        nonzero(&right.numerator);
    }
    // SAFETY: MP-2, MP-4, MP-5, MP-9 -- `nonzero` refused a zero divisor of
    // a quotient.
    unsafe { function(target, left, right) }
}

/// `target = left (operation) right` in place.
pub(crate) fn rational_combine_in_place(
    target: &mut Rational,
    operation: RationalOperation,
    right: &Rational,
) {
    let target: *mut Rational = target;
    let function = rational_operation(operation);
    if operation == RationalOperation::Quotient {
        nonzero(&right.numerator);
    }
    // SAFETY: MP-2, MP-4, MP-5, MP-9 -- the target is its own left
    // operand, one pointer for both; `nonzero` refused a zero divisor.
    unsafe { function(target, target, right) }
}

/// `target = -target` (`mpq_neg`).
pub(crate) fn rational_negate(target: &mut Rational) {
    let target: *mut Rational = target;
    // SAFETY: MP-2, MP-4, MP-9 -- in place, one pointer for both.
    unsafe { mpq_neg(target, target) }
}

/// `target = 1 / target` (`mpq_inv`); the target is not zero.
pub(crate) fn rational_invert(target: &mut Rational) {
    nonzero(&target.numerator);
    let target: *mut Rational = target;
    // SAFETY: MP-2, MP-4, MP-5, MP-9 -- in place, one pointer for both;
    // `nonzero` refused zero.
    unsafe { mpq_inv(target, target) }
}

// ---------------------------------------------------------------------------
// Floats.
// ---------------------------------------------------------------------------

/// The mark of a thread: its drop, as the thread ends, calls its function.
struct AtThreadEnd(fn());

impl Drop for AtThreadEnd {
    fn drop(&mut self) {
        (self.0)();
    }
}

/// Frees the caches MPFR keeps for the calling thread (MP-8).
fn free_thread_caches() {
    // SAFETY: MP-8 -- the thread's own caches alone, at its end; a value
    // that outlives it owns its limbs and holds nothing cached.
    unsafe { mpfr_free_cache2(FREE_LOCAL_CACHE) }
}

/// Whether MPFR was built as MP-8 asks: its flags and caches kept per
/// thread (`mpfr_buildopt_tls_p`), no cache shared between threads
/// (`mpfr_buildopt_sharedcache_p`).
fn thread_safe(thread_local_storage: c_int, shared_cache: c_int) -> bool {
    thread_local_storage != 0 && shared_cache == 0
}

/// Refuses to go on with an MPFR built otherwise than MP-8 asks, whose
/// values could not move between threads nor its caches be freed per
/// thread.
fn refuse_unless_thread_safe(thread_local_storage: c_int, shared_cache: c_int) {
    assert!(
        thread_safe(thread_local_storage, shared_cache),
        "MPFR keeps its flags and caches per thread and shares none (MP-8)"
    );
}

/// The mark of a thread that made a float, made once MPFR's build was
/// found to be as MP-8 asks.
fn thread_caches() -> AtThreadEnd {
    // SAFETY: MP-1 -- the function takes nothing and says how the library
    // was built.
    let thread_local = unsafe { mpfr_buildopt_tls_p() };
    // SAFETY: MP-1 -- as `mpfr_buildopt_tls_p`.
    let shared_cache = unsafe { mpfr_buildopt_sharedcache_p() };
    refuse_unless_thread_safe(thread_local, shared_cache);
    AtThreadEnd(free_thread_caches)
}

thread_local! {
    /// Set by the thread's first float, dropped as the thread ends.
    static THREAD_CACHES: AtThreadEnd = thread_caches();
}

impl Float {
    /// A NaN of `precision` bits, at least one (`mpfr_init2`).
    /// Accuracy: exact: a NaN, nothing rounded.
    pub(crate) fn not_a_number(precision: u32) -> Self {
        Self::initialised(c_long::from(precision.max(1)))
    }

    /// A NaN of twice the precision of `part`, which holds its square
    /// exactly: two to twice the greatest `u32` bits.
    /// Accuracy: exact: a NaN, nothing rounded.
    fn not_a_number_for_square_of(part: &Self) -> Self {
        Self::initialised(c_long::from(part.precision().max(1)) * 2)
    }

    /// A NaN of `precision` bits (`mpfr_init2`), which its callers make
    /// from one to twice the greatest `u32`.
    /// Accuracy: exact: a NaN, nothing rounded.
    fn initialised(precision: c_long) -> Self {
        THREAD_CACHES.try_with(|_| ()).ok();
        let mut float = MaybeUninit::<Self>::uninit();
        // SAFETY: MP-2, MP-3 -- `mpfr_init2` initialises the storage, to NaN,
        // at a precision of at least one bit and at most twice a `u32`, as
        // each caller makes it.
        unsafe { mpfr_init2(float.as_mut_ptr(), precision) };
        // SAFETY: MP-2 -- initialised by `mpfr_init2` just above.
        unsafe { float.assume_init() }
    }

    /// The precision in bits, `_mpfr_prec`: what `mpfr_get_prec`, a macro
    /// of mpfr.h, reads. It was made from a `u32` (MP-3).
    #[must_use]
    pub fn precision(&self) -> u32 {
        u32::try_from(self.precision).unwrap_or(u32::MAX)
    }
}

impl Drop for Float {
    fn drop(&mut self) {
        // SAFETY: MP-2 -- initialised by this module, cleared once, here.
        unsafe { mpfr_clear(self) }
    }
}

impl Clone for Float {
    fn clone(&self) -> Self {
        let mut float = Self::not_a_number(self.precision());
        // SAFETY: MP-2, MP-4 -- the same precision, so the copy is exact.
        unsafe { mpfr_set(&raw mut float, self, NEAREST) };
        float
    }
}

/// A value a float is set to, rounded to its precision.
#[derive(Debug, Clone, Copy)]
pub(crate) enum FloatValue<'a> {
    /// `mpfr_set`.
    Float(&'a Float),
    /// `mpfr_set_si`.
    Signed(i64),
    /// `mpfr_set_ui`.
    Unsigned(u64),
    /// `mpfr_set_d`.
    Double(f64),
    /// `mpfr_set_flt`.
    Single(f32),
    /// `mpfr_set_z`.
    Integer(&'a Integer),
    /// `mpfr_set_q`.
    Rational(&'a Rational),
    /// `mpfr_set_ui_2exp` of one: two to the power.
    PowerOfTwo(i64),
    /// `mpfr_const_pi`.
    Pi,
    /// `mpfr_set_inf`: an infinity, negative where `true`; exact.
    Infinity(bool),
}

/// `target = value`, to the nearest of its precision; the direction of the
/// rounding, [`direction`].
pub(crate) fn float_set(target: &mut Float, value: FloatValue<'_>) -> Ordering {
    // Each call writes the target and reads only the value it is given.
    let ternary = match value {
        // SAFETY: MP-2, MP-4 -- initialised floats, apart or the same.
        FloatValue::Float(source) => unsafe { mpfr_set(target, source, NEAREST) },
        // SAFETY: MP-2, MP-4 -- an initialised target, an integer read.
        FloatValue::Signed(value) => unsafe { mpfr_set_si(target, value, NEAREST) },
        // SAFETY: MP-2, MP-4 -- as the signed integer's.
        FloatValue::Unsigned(value) => unsafe { mpfr_set_ui(target, value, NEAREST) },
        // SAFETY: MP-2, MP-4 -- an initialised target, a double read.
        FloatValue::Double(value) => unsafe { mpfr_set_d(target, value, NEAREST) },
        // SAFETY: MP-2, MP-4 -- as the double's.
        FloatValue::Single(value) => unsafe { mpfr_set_flt(target, value, NEAREST) },
        // SAFETY: MP-2, MP-4 -- an initialised target and integer.
        FloatValue::Integer(value) => unsafe { mpfr_set_z(target, value, NEAREST) },
        // SAFETY: MP-2, MP-4 -- an initialised target and rational.
        FloatValue::Rational(value) => unsafe { mpfr_set_q(target, value, NEAREST) },
        // SAFETY: MP-2, MP-4 -- an initialised target; MPFR takes any
        // `long` exponent, an overflow being an infinity.
        FloatValue::PowerOfTwo(exponent) => unsafe {
            mpfr_set_ui_2exp(target, 1, exponent, NEAREST)
        },
        // SAFETY: MP-2, MP-4 -- an initialised target.
        FloatValue::Pi => unsafe { mpfr_const_pi(target, NEAREST) },
        FloatValue::Infinity(negative) => {
            // SAFETY: MP-2, MP-4 -- an initialised target; an infinity is exact.
            unsafe { mpfr_set_inf(target, if negative { -1 } else { 1 }) };
            0
        }
    };
    direction(ternary)
}

/// The direction of a rounding from MPFR's ternary value: whether the float
/// written is above the exact value (`Greater`), equal to it or below it.
fn direction(ternary: c_int) -> Ordering {
    ternary.cmp(&0)
}

/// MPFR's ternary value of a direction, as `mpfr_check_range` takes it.
fn ternary(direction: Ordering) -> c_int {
    match direction {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    }
}

/// `target` = the number `text` writes in hexadecimal, to the nearest of
/// its precision; whether MPFR read a number and all of the text
/// (`mpfr_strtofr`, which leaves `end` at the start where it reads none).
/// The safe module checked the text's alphabet first.
pub(crate) fn float_read_hexadecimal(target: &mut Float, text: &CString) -> bool {
    let start = text.as_ptr();
    let mut end: *mut c_char = ptr::null_mut();
    // SAFETY: MP-2, MP-4, MP-6 -- the text ends with its NUL, and MPFR sets
    // `end` to a place inside it.
    unsafe { mpfr_strtofr(target, start, &raw mut end, 16, NEAREST) };
    !text.as_bytes().is_empty() && end.cast_const() == start.wrapping_add(text.as_bytes().len())
}

/// The hexadecimal digits of a finite, nonzero float that read it back
/// exactly at its precision, a minus before them where it is negative,
/// and the exponent `e` of `0.digits * 16^e` (`mpfr_get_str_ndigits`, then
/// `mpfr_get_str`).
pub(crate) fn float_hexadecimal_digits(float: &Float) -> (String, i64) {
    // SAFETY: MP-3 -- base 16 and the float's own precision.
    let digits = unsafe { mpfr_get_str_ndigits(16, float.precision) };
    let mut exponent: c_long = 0;
    let text = written(digits.saturating_add(2).max(7), |buffer| {
        // SAFETY: MP-2, MP-6 -- the buffer holds `max(n + 2, 7)` bytes for
        // `n` digits, as the manual asks; the exponent is written to a
        // local.
        unsafe { mpfr_get_str(buffer, &raw mut exponent, 16, digits, float, NEAREST) };
    });
    (text, exponent)
}

/// The nearest double (`mpfr_get_d`).
pub(crate) fn float_to_double(float: &Float) -> f64 {
    // SAFETY: MP-2.
    unsafe { mpfr_get_d(float, NEAREST) }
}

/// The nearest single-precision float (`mpfr_get_flt`).
pub(crate) fn float_to_single(float: &Float) -> f32 {
    // SAFETY: MP-2.
    unsafe { mpfr_get_flt(float, NEAREST) }
}

/// `target` = the nearest integer of a finite float (`mpfr_get_z`).
pub(crate) fn float_to_integer(target: &mut Integer, float: &Float) {
    // SAFETY: MP-2, MP-4; the safe module asks only of a finite float, for
    // which MPFR sets no flag.
    unsafe { mpfr_get_z(target, float, NEAREST) };
}

/// The float rounded down to an unsigned long, saturated, of a float that
/// is not NaN (`mpfr_get_ui`, MP-7).
pub(crate) fn float_floor_to_unsigned(float: &Float) -> u64 {
    // SAFETY: MP-2, MP-7 -- the safe module asks only of what is not NaN.
    unsafe { mpfr_get_ui(float, DOWNWARD) }
}

/// The exponent of a regular float, `x = m * 2^e` with `m` in `[1/2, 1)`;
/// none for zero, an infinity or NaN (`mpfr_regular_p`, then
/// `mpfr_get_exp`, MP-7).
pub(crate) fn float_exponent(float: &Float) -> Option<i64> {
    // SAFETY: MP-2.
    let regular = unsafe { mpfr_regular_p(float) } != 0;
    // SAFETY: MP-2, MP-7 -- asked only of a regular float.
    regular.then(|| unsafe { mpfr_get_exp(float) })
}

/// A property of one float.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FloatProperty {
    /// `mpfr_zero_p`.
    Zero,
    /// `mpfr_number_p`: neither an infinity nor NaN.
    Finite,
    /// `mpfr_nan_p`.
    NotANumber,
    /// `mpfr_integer_p`.
    Integer,
    /// `mpfr_signbit`: the sign bit set, of a zero and NaN too.
    SignBit,
}

/// Whether a float has the property.
pub(crate) fn float_is(float: &Float, property: FloatProperty) -> bool {
    let function: FloatPredicate = match property {
        FloatProperty::Zero => mpfr_zero_p,
        FloatProperty::Finite => mpfr_number_p,
        FloatProperty::NotANumber => mpfr_nan_p,
        FloatProperty::Integer => mpfr_integer_p,
        FloatProperty::SignBit => mpfr_signbit,
    };
    // SAFETY: MP-2.
    unsafe { function(float) != 0 }
}

/// Whether an approximation within `2^(EXP(approximation) - error)` of a
/// value, its error of either sign, says the value's rounding to the
/// nearest of `precision` bits, ties to even (`mpfr_can_round` with
/// `MPFR_RNDN` for both directions): Ziv's test, which MPFR's own
/// functions loop on. A precision below one is asked as one (MP-3).
///
/// [`float_can_round_with_direction`] says the direction too.
pub(crate) fn float_can_round(approximation: &Float, error: i64, precision: u32) -> bool {
    // SAFETY: MP-2, MP-3 -- the approximation is only read, and the
    // precision is within MPFR's range.
    unsafe {
        mpfr_can_round(
            approximation,
            error,
            NEAREST,
            NEAREST,
            c_long::from(precision.max(1)),
        ) != 0
    }
}

/// Whether an approximation within `2^(EXP(approximation) - error)` of a
/// value says both the value's rounding to the nearest of `precision` bits
/// and the direction of that rounding: whether its rounding toward zero to
/// one bit more is said (`mpfr_can_round` with `MPFR_RNDN`, then
/// `MPFR_RNDZ` at `precision + 1`), as MPFR's own functions ask it where
/// they round to the nearest (`MPFR_CAN_ROUND`, and the manual's
/// `mpfr_can_round` for a value no float of that precision is). The
/// precision asked is at most `u32::MAX + 1`, within MPFR's (MP-3).
pub(crate) fn float_can_round_with_direction(
    approximation: &Float,
    error: i64,
    precision: u32,
) -> bool {
    // SAFETY: MP-2, MP-3 -- the approximation is only read, and the
    // precision is within MPFR's range.
    unsafe {
        mpfr_can_round(
            approximation,
            error,
            NEAREST,
            TOWARD_ZERO,
            c_long::from(precision.max(1)) + 1,
        ) != 0
    }
}

/// The order of two floats; none where either is NaN (`mpfr_unordered_p`,
/// then `mpfr_cmp`, which would set MPFR's erange flag for a NaN).
pub(crate) fn float_compare(left: &Float, right: &Float) -> Option<Ordering> {
    // SAFETY: MP-2.
    let unordered = unsafe { mpfr_unordered_p(left, right) } != 0;
    // SAFETY: MP-2 -- asked only of two numbers.
    (!unordered).then(|| unsafe { mpfr_cmp(left, right) }.cmp(&0))
}

/// A function of one float, to the nearest of the target's precision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FloatFunction {
    /// `mpfr_abs`.
    Absolute,
    /// `mpfr_sqrt`.
    SquareRoot,
    /// `mpfr_exp`.
    Exponential,
    /// `mpfr_log`.
    NaturalLogarithm,
    /// `mpfr_log2`.
    BinaryLogarithm,
    /// `mpfr_log10`.
    DecimalLogarithm,
    /// `mpfr_log1p`.
    LogarithmOfOnePlus,
    /// `mpfr_sin`.
    Sine,
    /// `mpfr_cos`.
    Cosine,
    /// `mpfr_gamma`.
    Gamma,
    /// `mpfr_rint_floor`.
    Floor,
    /// `mpfr_rint_ceil`.
    Ceiling,
    /// `mpfr_rint_round`: halves away from zero.
    NearestInteger,
    /// `mpfr_rint_trunc`.
    Truncation,
    /// `mpfr_frac`: of the source's sign.
    FractionalPart,
}

/// `target = function(source)`; the direction of the rounding,
/// [`direction`].
pub(crate) fn float_apply(target: &mut Float, function: FloatFunction, source: &Float) -> Ordering {
    let call: FloatUnary = match function {
        FloatFunction::Absolute => mpfr_abs,
        FloatFunction::SquareRoot => mpfr_sqrt,
        FloatFunction::Exponential => mpfr_exp,
        FloatFunction::NaturalLogarithm => mpfr_log,
        FloatFunction::BinaryLogarithm => mpfr_log2,
        FloatFunction::DecimalLogarithm => mpfr_log10,
        FloatFunction::LogarithmOfOnePlus => mpfr_log1p,
        FloatFunction::Sine => mpfr_sin,
        FloatFunction::Cosine => mpfr_cos,
        FloatFunction::Gamma => mpfr_gamma,
        FloatFunction::Floor => mpfr_rint_floor,
        FloatFunction::Ceiling => mpfr_rint_ceil,
        FloatFunction::NearestInteger => mpfr_rint_round,
        FloatFunction::Truncation => mpfr_rint_trunc,
        FloatFunction::FractionalPart => mpfr_frac,
    };
    // SAFETY: MP-2, MP-4.
    direction(unsafe { call(target, source, NEAREST) })
}

/// A function of a power of two whose exponent may lie beyond MPFR's
/// default exponent range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PowerOfTwoFunction {
    /// `mpfr_acos`.
    InverseCosine,
    /// `mpfr_acosh`.
    InverseHyperbolicCosine,
}

/// `target = function(2^exponent)`, or of `-2^exponent` where `negative`,
/// to the nearest of the target's precision: the power made exactly, and
/// the function taken, with MPFR's exponent range widened to its greatest
/// and set back before this returns (MP-10) -- so the power is exact for
/// every exponent of MPFR's greatest range, beyond the default one of
/// about `2^30` either way. The value is within the default range for
/// every such exponent: an inverse cosine lies in `[0, pi]`, and the
/// inverse hyperbolic cosine of `2^e` below `(e + 1) ln 2`.
pub(crate) fn float_of_power_of_two(
    target: &mut Float,
    function: PowerOfTwoFunction,
    negative: bool,
    exponent: i64,
) {
    let call: FloatUnary = match function {
        PowerOfTwoFunction::InverseCosine => mpfr_acos,
        PowerOfTwoFunction::InverseHyperbolicCosine => mpfr_acosh,
    };
    let range = WidenedRange::new();
    let mut power_of_two = Float::not_a_number(1);
    let power: *mut Float = &raw mut power_of_two;
    // The power and the target are written and read within the widened
    // range of this thread alone, which is set back before any other float
    // of it is asked of, the power cleared before; a power of two of one
    // bit is exact at any exponent of that range.
    // SAFETY: MP-2, MP-4, MP-10 -- an initialised power written within the
    // widened range.
    unsafe { mpfr_set_ui_2exp(power, 1, exponent, NEAREST) };
    if negative {
        // SAFETY: MP-2, MP-4, MP-10 -- the power negated in place, exact.
        unsafe { mpfr_neg(power, power, NEAREST) };
    }
    // SAFETY: MP-2, MP-4, MP-10 -- the target written from the power, apart,
    // within the widened range; the value lies within the default one.
    unsafe { call(target, power, NEAREST) };
    drop(power_of_two);
    drop(range);
}

/// The computation [`float_in_widened_range`] runs: of two floats and a
/// precision, a float correctly rounded to that precision in MPFR's
/// greatest exponent range, and the direction of its rounding. A function,
/// not a closure, so that it captures nothing a float made in the widened
/// range could be left in (MP-10).
pub(crate) type WidenedComputation = fn(&Float, &Float, u32) -> (Float, Ordering);

/// MPFR's exponent range of the thread, widened to its greatest while this
/// lives and set back to what it was when this is dropped -- by a panic's
/// unwinding too (MP-10).
struct WidenedRange {
    /// The least and the greatest exponent before.
    before: (c_long, c_long),
}

impl WidenedRange {
    /// The range widened.
    fn new() -> Self {
        // This thread's range alone, set back by `drop`.
        let before = exponent_range();
        widen_exponent_range();
        Self { before }
    }
}

impl Drop for WidenedRange {
    fn drop(&mut self) {
        // The range as it was, which MPFR took before.
        set_exponent_range(self.before.0, self.before.1);
    }
}

/// `compute(x, y, precision)`, run with MPFR's exponent range widened to its
/// greatest, so that nothing it makes overflows or underflows; its result,
/// correctly rounded to `precision` there with the direction of that
/// rounding, then brought into the default range as MPFR brings its own
/// functions' (`MPFR_SAVE_EXPO_FREE`, then `mpfr_check_range`): an infinity
/// beyond the range's top, and below its bottom zero or the least float,
/// rounded to the nearest by the direction -- the one correctly rounded
/// value in the default range. Every float `compute` makes but its result
/// is dropped within it, before the range is set back (MP-10).
pub(crate) fn float_in_widened_range(
    compute: WidenedComputation,
    x: &Float,
    y: &Float,
    precision: u32,
) -> Float {
    let range = WidenedRange::new();
    let (mut value, direction) = compute(x, y, precision);
    drop(range);
    // SAFETY: MP-2, MP-4, MP-10 -- the result of the widened range, rounded
    // there with this direction, is what `mpfr_check_range` takes.
    unsafe { mpfr_check_range(&raw mut value, ternary(direction), NEAREST) };
    value
}

/// What [`parts_in_widened_range`] runs: of operands of a type that is
/// `Copy` -- borrowed floats of the default range at most -- two floats,
/// each correctly rounded in MPFR's greatest exponent range with the
/// direction of its rounding, or none; a function, not a closure, so that
/// it captures nothing a float made in the widened range could be left in
/// (MP-10).
pub(crate) type WidenedParts<A> = fn(A) -> Option<[(Float, Ordering); 2]>;

/// `compute(operands)`, run with MPFR's exponent range widened to its
/// greatest, so that nothing it makes overflows or underflows, and set back
/// before this returns; each of its two results then brought into the
/// default range as [`float_in_widened_range`] brings its one, and every
/// other float `compute` makes dropped within it (MP-10).
pub(crate) fn parts_in_widened_range<A: Copy>(
    compute: WidenedParts<A>,
    operands: A,
) -> Option<[Float; 2]> {
    let range = WidenedRange::new();
    let parts = compute(operands);
    drop(range);
    parts.map(|parts| {
        parts.map(|(mut value, direction)| {
            // SAFETY: MP-2, MP-4, MP-10 -- a result of the widened range,
            // rounded there with this direction, is what `mpfr_check_range`
            // takes.
            unsafe { mpfr_check_range(&raw mut value, ternary(direction), NEAREST) };
            value
        })
    })
}

/// `target = a b + c d`, rounded once (`mpfr_fmma`, both products exact
/// within it).
pub(crate) fn float_sum_of_products(target: &mut Float, products: [(&Float, &Float); 2]) {
    let [(a, b), (c, d)] = products;
    // SAFETY: MP-2, MP-4.
    unsafe { mpfr_fmma(target, a, b, c, d, NEAREST) };
}

/// `target = x^2 + y^2`, rounded once (`mpfr_fmma`, both products exact
/// within it); the direction of the rounding, [`direction`].
pub(crate) fn float_sum_of_squares(target: &mut Float, x: &Float, y: &Float) -> Ordering {
    // SAFETY: MP-2, MP-4.
    direction(unsafe { mpfr_fmma(target, x, x, y, y, NEAREST) })
}

/// `target = x^2 + y^2 - 1` of an `x` with `|x|` in `[1/2, 2)`, rounded
/// once: `(|x| - 1)(|x| + 1) + y^2` by `mpfr_fmma`, whose factors are exact
/// -- `|x| - 1` within `[-1/2, 1)` at `x`'s precision `p`, a multiple of
/// `x`'s last place, `2^(1 - p)` at most, below one, so of `p - 1` bits at
/// most, and `|x| + 1` within `[3/2, 3)` at `p + 1` --
/// so that the one rounding is of the exact value however near one `x^2 +
/// y^2` lies; the direction of the rounding, [`direction`]. Of an `x`
/// outside the interval the factors are rounded, and the value with them.
pub(crate) fn float_sum_of_squares_less_one(target: &mut Float, x: &Float, y: &Float) -> Ordering {
    let mut one = Float::initialised(1);
    let mut below = Float::initialised(x.precision);
    let mut above = Float::initialised(x.precision + 1);
    let (one_place, below_place, above_place): (*mut Float, *mut Float, *mut Float) =
        (&raw mut one, &raw mut below, &raw mut above);
    // The three intermediates are this function's own, each written in
    // place through its one pointer.
    // SAFETY: MP-2, MP-4 -- an initialised float made one, exact at one bit.
    unsafe { mpfr_set_ui(one_place, 1, NEAREST) };
    // SAFETY: MP-2, MP-3, MP-4 -- `x`'s magnitude into an initialised
    // intermediate apart from it.
    unsafe { mpfr_abs(below_place, x, NEAREST) };
    // SAFETY: MP-2, MP-4 -- one taken from it in place.
    unsafe { mpfr_sub(below_place, below_place, one_place, NEAREST) };
    // SAFETY: MP-2, MP-3, MP-4 -- as the one below.
    unsafe { mpfr_abs(above_place, x, NEAREST) };
    // SAFETY: MP-2, MP-4 -- one added to it in place.
    unsafe { mpfr_add(above_place, above_place, one_place, NEAREST) };
    // SAFETY: MP-2, MP-4 -- the target written from four initialised floats
    // apart from it.
    let ternary = unsafe { mpfr_fmma(target, below_place, above_place, y, y, NEAREST) };
    direction(ternary)
}

/// `target = -target` (`mpfr_neg`), exact at its own precision.
pub(crate) fn float_negate(target: &mut Float) {
    let target: *mut Float = target;
    // SAFETY: MP-2, MP-4 -- in place, one pointer for both.
    unsafe { mpfr_neg(target, target, NEAREST) };
}

/// `target = ln |gamma(source)|` (`mpfr_lgamma`; the sign it writes is
/// dropped).
pub(crate) fn float_logarithm_of_absolute_gamma(target: &mut Float, source: &Float) {
    let mut sign: c_int = 0;
    // SAFETY: MP-2, MP-4 -- the sign is written to a local.
    unsafe { mpfr_lgamma(target, &raw mut sign, source, NEAREST) };
}

/// `target` = the real `degree`-th root of `source` (`mpfr_rootn_ui`).
pub(crate) fn float_root(target: &mut Float, source: &Float, degree: u32) {
    // SAFETY: MP-2, MP-4.
    unsafe { mpfr_rootn_ui(target, source, c_ulong::from(degree), NEAREST) };
}

/// An operation of two floats, to the nearest of the target's precision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FloatOperation {
    /// `mpfr_add`.
    Sum,
    /// `mpfr_sub`.
    Difference,
    /// `mpfr_mul`.
    Product,
    /// `mpfr_div`.
    Quotient,
    /// `mpfr_pow`.
    Power,
}

/// The function of an operation.
fn float_operation(operation: FloatOperation) -> FloatBinary {
    match operation {
        FloatOperation::Sum => mpfr_add,
        FloatOperation::Difference => mpfr_sub,
        FloatOperation::Product => mpfr_mul,
        FloatOperation::Quotient => mpfr_div,
        FloatOperation::Power => mpfr_pow,
    }
}

/// `target = left (operation) right`; the direction of the rounding,
/// [`direction`].
pub(crate) fn float_combine(
    target: &mut Float,
    left: &Float,
    operation: FloatOperation,
    right: &Float,
) -> Ordering {
    let call = float_operation(operation);
    // SAFETY: MP-2, MP-4.
    direction(unsafe { call(target, left, right, NEAREST) })
}

/// `target = base^exponent` for an integer exponent (`mpfr_pow_si`).
pub(crate) fn float_power_of_integer(target: &mut Float, base: &Float, exponent: i64) {
    // SAFETY: MP-2, MP-4.
    unsafe { mpfr_pow_si(target, base, exponent, NEAREST) };
}

/// `target = source * 2^exponent` (`mpfr_mul_2si`).
pub(crate) fn float_scale(target: &mut Float, source: &Float, exponent: i64) {
    // SAFETY: MP-2, MP-4.
    unsafe { mpfr_mul_2si(target, source, exponent, NEAREST) };
}

/// A part of a complex number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ComplexPart {
    /// The real part, `mpc_realref`.
    Real,
    /// The imaginary part, `mpc_imagref`.
    Imaginary,
}

/// `target = atan2(u, h)` of a finite `z` and `u` its part `along`, to the
/// nearest of the target's precision (`mpfr_atan2`), where `h` is `(1 -
/// |z|^2) / 2` rounded once to the nearest of `working` bits (`mpfr_sum`
/// of one and the parts' squares negated, then halved); whether `h` was
/// exact at `working` bits, its ternary value zero. The value is the
/// argument of `h + u i`: along the imaginary part, of `(1 + z)(1 - conj
/// z) / 2`, twice the imaginary part of `atanh z`; along the real part,
/// the same of `iz`, twice the real part of `atan z`.
///
/// Each square is exact, at twice its part's precision, and `mpfr_sum`
/// rounds the exact sum once whatever its terms' exponents, so `h` is
/// within `2^-working` of the exact value relatively, the cancellation
/// near the unit circle included. The square of a part beyond `2^(2^29)`
/// lies beyond MPFR's default exponent range, so the whole is computed with
/// the range widened to MPFR's greatest and set back before this returns
/// (MP-10). The target lies within the default range: where `h` is above
/// zero, `|z| < 1` and `h` is at most one half, so `|atan(u / h)| >=
/// min(|u|, pi/4)`; elsewhere it is `pi/2` or more, and zero or `pi` where
/// `u` is zero.
pub(crate) fn float_argument_of_complement(
    target: &mut Float,
    z: &Complex,
    along: ComplexPart,
    working: u32,
) -> bool {
    let ordinate = z.part(along);
    let mut one = Float::not_a_number(1);
    let mut real_square = Float::not_a_number_for_square_of(&z.real);
    let mut imaginary_square = Float::not_a_number_for_square_of(&z.imaginary);
    let mut half = Float::not_a_number(working);
    let (one_term, real_term, imaginary_term, half_term): (
        *mut Float,
        *mut Float,
        *mut Float,
        *mut Float,
    ) = (
        &raw mut one,
        &raw mut real_square,
        &raw mut imaginary_square,
        &raw mut half,
    );
    let range = WidenedRange::new();
    // Every float is initialised and written within the widened range of
    // this thread alone, which is set back before any other float of it is
    // asked of; the four made here, the squares among them, are cleared
    // before, and the target, the one float written that outlives the call,
    // lies within the default range (above). A square at twice its part's
    // precision is exact, and so is the negation and the halving within the
    // widened range.
    // SAFETY: MP-2, MP-4, MP-10 -- an initialised float made one.
    unsafe { mpfr_set_ui(one_term, 1, NEAREST) };
    // SAFETY: MP-2, MP-3, MP-4, MP-10 -- the real part squared exactly into
    // a float of twice its precision, apart from it.
    unsafe { mpfr_sqr(real_term, &raw const z.real, NEAREST) };
    // SAFETY: MP-2, MP-4, MP-10 -- negated in place, exact.
    unsafe { mpfr_neg(real_term, real_term, NEAREST) };
    // SAFETY: MP-2, MP-3, MP-4, MP-10 -- as the real part's square.
    unsafe { mpfr_sqr(imaginary_term, &raw const z.imaginary, NEAREST) };
    // SAFETY: MP-2, MP-4, MP-10 -- negated in place, exact.
    unsafe { mpfr_neg(imaginary_term, imaginary_term, NEAREST) };
    let terms = [one_term, real_term, imaginary_term];
    // SAFETY: MP-2, MP-4, MP-10 -- an array of three initialised floats,
    // summed into a fourth apart from them.
    let exact = unsafe { mpfr_sum(half_term, terms.as_ptr(), 3, NEAREST) } == 0;
    // SAFETY: MP-2, MP-4, MP-10 -- halved in place, exact in the widened
    // range.
    unsafe { mpfr_mul_2si(half_term, half_term, -1, NEAREST) };
    // SAFETY: MP-2, MP-4, MP-10 -- the target written from two initialised
    // floats apart from it; it lies within the default range (above).
    unsafe { mpfr_atan2(target, ordinate, half_term, NEAREST) };
    drop((one, real_square, imaginary_square, half));
    drop(range);
    exact
}

/// The exponent range of this thread's floats, its least and greatest
/// (`mpfr_get_emin`, `mpfr_get_emax`).
fn exponent_range() -> (c_long, c_long) {
    // SAFETY: MP-10 -- the range read, nothing written.
    let least = unsafe { mpfr_get_emin() };
    // SAFETY: MP-10 -- as the least.
    let greatest = unsafe { mpfr_get_emax() };
    (least, greatest)
}

/// This thread's exponent range widened to MPFR's greatest, for one
/// computation that sets it back with [`set_exponent_range`] before any
/// other float of the thread is asked of (MP-10).
fn widen_exponent_range() {
    // SAFETY: MP-10 -- the least exponent MPFR allows, read.
    let least = unsafe { mpfr_get_emin_min() };
    // SAFETY: MP-10 -- the greatest exponent MPFR allows, read.
    let greatest = unsafe { mpfr_get_emax_max() };
    set_exponent_range(least, greatest);
}

/// This thread's exponent range set to `least` and `greatest` (MP-10):
/// the range MPFR allows, or the one read before it was widened.
fn set_exponent_range(least: c_long, greatest: c_long) {
    // SAFETY: MP-10 -- a least exponent within MPFR's allowed range, on this
    // thread alone, whose floats lie within it (the callers').
    unsafe { mpfr_set_emin(least) };
    // SAFETY: MP-10 -- as the least.
    unsafe { mpfr_set_emax(greatest) };
}

// ---------------------------------------------------------------------------
// Complex numbers.
// ---------------------------------------------------------------------------

impl Complex {
    /// NaN in both parts, of `precision` bits each (two `mpfr_init2`, as
    /// `mpc_init2` makes them).
    /// Accuracy: exact: a NaN in each part, nothing rounded.
    pub(crate) fn not_a_number(precision: u32) -> Self {
        Self {
            real: Float::not_a_number(precision),
            imaginary: Float::not_a_number(precision),
        }
    }

    /// The real part: `mpc_realref`, the first member.
    /// Accuracy: exact: the part itself.
    #[must_use]
    pub const fn real(&self) -> &Float {
        &self.real
    }

    /// The imaginary part: `mpc_imagref`, the second member.
    /// Accuracy: exact: the part itself.
    #[must_use]
    pub const fn imaginary(&self) -> &Float {
        &self.imaginary
    }

    /// The part `which`: [`Self::real`] or [`Self::imaginary`].
    /// Accuracy: exact: the part itself.
    #[must_use]
    pub(crate) const fn part(&self, which: ComplexPart) -> &Float {
        match which {
            ComplexPart::Real => &self.real,
            ComplexPart::Imaginary => &self.imaginary,
        }
    }

    /// `real + imaginary i` of two floats moved in whole, each part of its
    /// own precision, as `mpc_init3` lets them differ; the number's
    /// precision is its real part's.
    /// Accuracy: exact: both parts moved in whole.
    #[must_use]
    pub const fn from_parts(real: Float, imaginary: Float) -> Self {
        Self { real, imaginary }
    }

    /// Its real and its imaginary part, moved out whole.
    /// Accuracy: exact: both parts moved out whole.
    #[must_use]
    pub fn into_parts(self) -> (Float, Float) {
        (self.real, self.imaginary)
    }
}

/// `target = real + imaginary i`, each part to the nearest of the target's
/// precision (`mpfr_set` of each part, as `mpc_set_fr_fr` sets them).
pub(crate) fn complex_set_parts(target: &mut Complex, real: &Float, imaginary: &Float) {
    float_set(&mut target.real, FloatValue::Float(real));
    float_set(&mut target.imaginary, FloatValue::Float(imaginary));
}

impl Clone for Complex {
    fn clone(&self) -> Self {
        Self {
            real: self.real.clone(),
            imaginary: self.imaginary.clone(),
        }
    }
}

/// A function of one complex number, to the nearest of the target's
/// precision in each part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ComplexFunction {
    /// `mpc_neg`.
    Negation,
    /// `mpc_conj`.
    Conjugate,
    /// `mpc_log`, the principal branch.
    NaturalLogarithm,
    /// `mpc_exp`.
    Exponential,
    /// `mpc_sin`.
    Sine,
    /// `mpc_cos`.
    Cosine,
    /// `mpc_tan`.
    Tangent,
    /// `mpc_asin`.
    InverseSine,
    /// `mpc_acos`.
    InverseCosine,
    /// `mpc_atan`.
    InverseTangent,
    /// `mpc_sinh`.
    HyperbolicSine,
    /// `mpc_cosh`.
    HyperbolicCosine,
    /// `mpc_tanh`.
    HyperbolicTangent,
    /// `mpc_asinh`.
    InverseHyperbolicSine,
    /// `mpc_acosh`.
    InverseHyperbolicCosine,
    /// `mpc_atanh`.
    InverseHyperbolicTangent,
}

/// `target = function(source)`.
pub(crate) fn complex_apply(target: &mut Complex, function: ComplexFunction, source: &Complex) {
    let call: ComplexUnary = match function {
        ComplexFunction::Negation => mpc_neg,
        ComplexFunction::Conjugate => mpc_conj,
        ComplexFunction::NaturalLogarithm => mpc_log,
        ComplexFunction::Exponential => mpc_exp,
        ComplexFunction::Sine => mpc_sin,
        ComplexFunction::Cosine => mpc_cos,
        ComplexFunction::Tangent => mpc_tan,
        ComplexFunction::InverseSine => mpc_asin,
        ComplexFunction::InverseCosine => mpc_acos,
        ComplexFunction::InverseTangent => mpc_atan,
        ComplexFunction::HyperbolicSine => mpc_sinh,
        ComplexFunction::HyperbolicCosine => mpc_cosh,
        ComplexFunction::HyperbolicTangent => mpc_tanh,
        ComplexFunction::InverseHyperbolicSine => mpc_asinh,
        ComplexFunction::InverseHyperbolicCosine => mpc_acosh,
        ComplexFunction::InverseHyperbolicTangent => mpc_atanh,
    };
    // SAFETY: MP-2, MP-4.
    unsafe { call(target, source, NEAREST_BOTH) };
}

/// A real function of one complex number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ComplexMeasure {
    /// `mpc_abs`, the modulus.
    Absolute,
    /// `mpc_arg`, the argument in `(-pi, pi]`.
    Argument,
}

/// `target = measure(source)`, to the nearest of the target's precision.
pub(crate) fn complex_measure(target: &mut Float, measure: ComplexMeasure, source: &Complex) {
    let call: ComplexMeasured = match measure {
        ComplexMeasure::Absolute => mpc_abs,
        ComplexMeasure::Argument => mpc_arg,
    };
    // SAFETY: MP-2, MP-4; MPFR's rounding to the nearest, as MPC's
    // `mpfr_rnd_t` argument here.
    unsafe { call(target, source, NEAREST) };
}

/// An operation of two complex numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ComplexOperation {
    /// `mpc_add`.
    Sum,
    /// `mpc_sub`.
    Difference,
    /// `mpc_mul`.
    Product,
    /// `mpc_div`.
    Quotient,
    /// `mpc_pow`.
    Power,
}

/// `target = left (operation) right`.
pub(crate) fn complex_combine(
    target: &mut Complex,
    left: &Complex,
    operation: ComplexOperation,
    right: &Complex,
) {
    // Each arm a function of one signature, which the arms coerce to.
    let call = match operation {
        ComplexOperation::Sum => mpc_add,
        ComplexOperation::Difference => mpc_sub,
        ComplexOperation::Product => mpc_mul,
        ComplexOperation::Quotient => mpc_div,
        ComplexOperation::Power => mpc_pow,
    };
    // SAFETY: MP-2, MP-4.
    unsafe { call(target, left, right, NEAREST_BOTH) };
}

/// `target = left * right` for an integer `right`, each part multiplied
/// (`mpc_mul_si`).
pub(crate) fn complex_product_by_integer(target: &mut Complex, left: &Complex, right: i64) {
    // SAFETY: MP-2, MP-4.
    unsafe { mpc_mul_si(target, left, right, NEAREST_BOTH) };
}

/// `target = left * right` for a real `right`, each part multiplied
/// (`mpc_mul_fr`).
pub(crate) fn complex_product_by_real(target: &mut Complex, left: &Complex, right: &Float) {
    // SAFETY: MP-2, MP-4.
    unsafe { mpc_mul_fr(target, left, right, NEAREST_BOTH) };
}

/// `target = left / right` for a natural `right`, each part divided, an
/// infinity or NaN for zero as MPFR divides (`mpc_div_ui`).
pub(crate) fn complex_quotient_by_natural(target: &mut Complex, left: &Complex, right: u32) {
    // SAFETY: MP-2, MP-4 -- MPFR, not GMP, divides here: a zero divisor
    // gives an infinity or NaN, no signal.
    unsafe { mpc_div_ui(target, left, c_ulong::from(right), NEAREST_BOTH) };
}

/// `target = base^exponent` for an integer exponent (`mpc_pow_si`).
pub(crate) fn complex_power_of_integer(target: &mut Complex, base: &Complex, exponent: i64) {
    // SAFETY: MP-2, MP-4.
    unsafe { mpc_pow_si(target, base, exponent, NEAREST_BOTH) };
}

/// `target = base^exponent` for a real exponent (`mpc_pow_fr`).
pub(crate) fn complex_power_of_real(target: &mut Complex, base: &Complex, exponent: &Float) {
    // SAFETY: MP-2, MP-4.
    unsafe { mpc_pow_fr(target, base, exponent, NEAREST_BOTH) };
}

#[cfg(test)]
mod tests {
    use std::ffi::{CStr, c_char, c_int, c_long, c_ulong};
    use std::mem::size_of;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    use atomos_testkit::floats;
    use proptest::prelude::{any, prop_assert, prop_assert_eq, prop_oneof, proptest};
    use proptest::strategy::{Just, Strategy};

    use super::{Complex, Float, Integer, Rational};

    // The libraries' own words for what the crate does another way: their
    // versions, and the functions of an integer or a double operand that
    // the crate replaces by an exact operand (float.rs) or one quotient
    // (complex.rs). Declared here alone, for the tests that hold the two
    // ways to be the same bit for bit.
    // SAFETY: MP-1, the declarations as gmp.h, mpfr.h and mpc.h give them.
    #[link(name = "gmp")]
    // SAFETY: MP-1, as gmp.h declares them for Debian's amd64.
    unsafe extern "C" {
        #[link_name = "__gmp_version"]
        static GMP_VERSION: *const c_char;
    }

    // SAFETY: MP-1, as mpfr.h declares them.
    #[link(name = "mpfr")]
    // SAFETY: MP-1, as mpfr.h declares them for Debian's amd64.
    unsafe extern "C" {
        fn mpfr_get_version() -> *const c_char;
        fn mpfr_get_prec(float: *const Float) -> c_long;
        fn mpfr_get_exp(float: *const Float) -> c_long;
        fn mpfr_set_si(target: *mut Float, value: c_long, rounding: c_int) -> c_int;
        fn mpfr_set_d(target: *mut Float, value: f64, rounding: c_int) -> c_int;
        fn mpfr_add_ui(
            target: *mut Float,
            left: *const Float,
            right: c_ulong,
            rounding: c_int,
        ) -> c_int;
        fn mpfr_mul_ui(
            target: *mut Float,
            left: *const Float,
            right: c_ulong,
            rounding: c_int,
        ) -> c_int;
        fn mpfr_div_si(
            target: *mut Float,
            left: *const Float,
            right: c_long,
            rounding: c_int,
        ) -> c_int;
        fn mpfr_div_d(target: *mut Float, left: *const Float, right: f64, rounding: c_int)
        -> c_int;
        fn mpfr_ui_div(
            target: *mut Float,
            left: c_ulong,
            right: *const Float,
            rounding: c_int,
        ) -> c_int;
        fn mpfr_ui_sub(
            target: *mut Float,
            left: c_ulong,
            right: *const Float,
            rounding: c_int,
        ) -> c_int;
        fn mpfr_pow_z(
            target: *mut Float,
            base: *const Float,
            exponent: *const Integer,
            rounding: c_int,
        ) -> c_int;
        fn mpfr_div_2ui(
            target: *mut Float,
            source: *const Float,
            bits: c_ulong,
            rounding: c_int,
        ) -> c_int;
        fn mpfr_mul_2ui(
            target: *mut Float,
            source: *const Float,
            bits: c_ulong,
            rounding: c_int,
        ) -> c_int;
    }

    // SAFETY: MP-1, as mpc.h declares them.
    #[link(name = "mpc")]
    // SAFETY: MP-1, as mpc.h declares them for Debian's amd64.
    unsafe extern "C" {
        fn mpc_get_version() -> *const c_char;
        fn mpc_ui_div(
            target: *mut Complex,
            left: c_ulong,
            right: *const Complex,
            rounding: c_int,
        ) -> c_int;
        fn mpc_fr_div(
            target: *mut Complex,
            left: *const Float,
            right: *const Complex,
            rounding: c_int,
        ) -> c_int;
    }

    /// A version text, copied (MP-6).
    fn version(text: *const c_char) -> String {
        assert!(!text.is_null(), "a library names its version");
        // SAFETY: MP-6 -- a constant NUL-terminated string the library
        // keeps for the process's life, not null.
        unsafe { CStr::from_ptr(text) }
            .to_string_lossy()
            .into_owned()
    }

    /// The bits of a float that tell it from every other: its precision,
    /// and its exact text, which says the sign of a zero too.
    fn bits(float: &Float) -> (u32, String) {
        (float.precision(), float.to_hexadecimal())
    }

    /// A double, ordinary or one of the values MPFR treats apart.
    fn double() -> impl Strategy<Value = f64> {
        prop_oneof![
            any::<f64>(),
            floats::within(-1.0e6..1.0e6f64),
            Just(0.0),
            Just(-0.0),
            Just(f64::INFINITY),
            Just(f64::NEG_INFINITY),
            Just(f64::NAN),
            Just(f64::MIN_POSITIVE),
        ]
    }

    /// The libraries linked name the major versions whose ABI the
    /// declarations follow.
    ///
    /// Verifies: MP-1, REQ-NUM-6. Technique: partition. Oracle: observation.
    #[test]
    fn the_libraries_are_the_major_versions_whose_abi_is_declared_mp_1() {
        // SAFETY: MP-1 -- a constant GMP sets once.
        let gmp = version(unsafe { GMP_VERSION });
        // SAFETY: MP-1 -- no argument.
        let mpfr = version(unsafe { mpfr_get_version() });
        // SAFETY: MP-1 -- no argument.
        let mpc = version(unsafe { mpc_get_version() });
        assert!(gmp.starts_with("6."), "GMP {gmp}");
        assert!(mpfr.starts_with("4."), "MPFR {mpfr}");
        assert!(mpc.starts_with("1."), "MPC {mpc}");
    }

    /// The structures have the headers' sizes, and their fields read what the
    /// libraries' own functions read.
    ///
    /// Verifies: MP-1, REQ-NUM-6. Technique: partition. Oracle: reference.
    #[test]
    fn the_structures_are_laid_out_as_the_headers_lay_them_mp_1() {
        assert_eq!(size_of::<Integer>(), 16);
        assert_eq!(size_of::<Rational>(), 32);
        assert_eq!(size_of::<Float>(), 32);
        assert_eq!(size_of::<Complex>(), 64);
        // The precision, the sign and the exponent are where mpfr.h has
        // them: the fields read what MPFR's own functions read.
        for precision in [1, 2, 53, 64, 77, 2000, 65_536] {
            let float = Float::not_a_number(precision);
            // SAFETY: MP-2 -- an initialised float.
            let read = unsafe { mpfr_get_prec(&raw const float) };
            assert_eq!(read, c_long::from(precision));
            assert_eq!(float.precision, read);
        }
        let mut float = Float::not_a_number(64);
        super::float_set(&mut float, super::FloatValue::Double(-1.5));
        assert_eq!(float.sign, -1);
        // SAFETY: MP-2, MP-7 -- an initialised regular float.
        assert_eq!(float.exponent, unsafe { mpfr_get_exp(&raw const float) });
        assert_eq!(float.exponent, 1);
        // An integer's size counts its limbs and carries its sign, as
        // `mpz_sgn` reads it, and its first limb is its lowest 64 bits.
        let mut integer = Integer::zero();
        assert_eq!(integer.signed_size(), 0);
        super::integer_set_signed(&mut integer, -5);
        assert_eq!(integer.size, -1);
        assert!(integer.allocated >= 1);
        // SAFETY: MP-1 -- a nonzero integer has at least one limb, which
        // its pointer points to.
        assert_eq!(unsafe { *integer.limbs }, 5);
        // A rational's numerator comes first, its denominator second.
        let half = Rational::fraction(-6, 4);
        assert_eq!(half.numerator().to_i64(), Some(-3));
        assert_eq!(half.denominator().to_i64(), Some(2));
        // A complex number's real part comes first.
        let complex = Complex::with_rounded_parts(8, &Float::from(1), &Float::from(-2));
        assert_eq!(complex.real().to_f64(), 1.0);
        assert_eq!(complex.imaginary().to_f64(), -2.0);
    }

    /// Values and their clones are dropped many times over without a second
    /// free, and a clone keeps its value when the original changes.
    ///
    /// Verifies: MP-2, REQ-NUM-6. Technique: state-transition. Oracle: invariant.
    #[test]
    fn every_value_is_cleared_once_and_a_clone_is_its_own_mp_2() {
        // A rational or a complex number cleared by itself and by its
        // members would free each member twice: glibc aborts at the second
        // free of the first one dropped, which is how this was found.
        for round in 0..2_000i64 {
            let rational = Rational::fraction(round, 7);
            let complex =
                Complex::with_rounded_parts(64, &Float::from(round), &Float::from(-round));
            let copies = (
                rational.clone(),
                complex.clone(),
                Integer::from(round).clone(),
            );
            drop(rational);
            drop(complex);
            assert_eq!(copies.0, Rational::fraction(round, 7));
            assert_eq!(*copies.1.imaginary(), -Float::from(round));
            assert_eq!(copies.2, round);
        }
        let mut original = Integer::from(1);
        let copy = original.clone();
        super::integer_negate(&mut original);
        assert_eq!((original.to_i64(), copy.to_i64()), (Some(-1), Some(1)));
    }

    /// A precision of nought bits is taken as MPFR's least, one.
    ///
    /// Verifies: MP-3, REQ-NUM-6. Technique: boundary. Oracle: specification.
    #[test]
    fn a_precision_below_one_bit_is_one_mp_3() {
        assert_eq!(Float::not_a_number(0).precision(), 1);
        assert_eq!(Float::new(0).precision(), 1);
        assert_eq!(Complex::from_real(Float::new(0)).precision(), 1);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NUM-6. Technique: property. Oracle: reference.
        #[test]
        fn a_power_of_a_canonical_fraction_is_canonical_mp_9(
            numerator in prop_oneof![Just(0i64), any::<i64>()],
            denominator in 1i64..,
            exponent in 0u32..12,
        ) {
            let fraction = Rational::fraction(numerator, denominator);
            let power = super::rational_power(&fraction, exponent);
            prop_assert!(power.is_some(), "{} bits at most", 64 * 12);
            let power = power.unwrap_or_default();
            let mut canonical = Rational::zero();
            super::rational_set_fraction(
                &mut canonical,
                &fraction.numerator().power(exponent).unwrap_or_default(),
                &fraction.denominator().power(exponent).unwrap_or_default(),
            );
            prop_assert_eq!(power.numerator(), canonical.numerator());
            prop_assert_eq!(power.denominator(), canonical.denominator());
        }
    }

    /// Verifies: REQ-NUM-2. Technique: partition. Oracle: specification.
    #[test]
    fn each_operation_is_dispatched_in_one_place_to_its_own_function() {
        use super::{IntegerOperation, RationalOperation};
        let (left, right) = (-123_456_789_i64, 987_654_i64);
        let expected = [
            (IntegerOperation::Sum, -122_469_135),
            (IntegerOperation::Difference, -124_444_443),
            (IntegerOperation::Product, -121_932_591_483_006),
            (IntegerOperation::And, left & right),
            (IntegerOperation::Or, left | right),
            (IntegerOperation::ExclusiveOr, left ^ right),
            (IntegerOperation::GreatestCommonDivisor, 3),
            (IntegerOperation::LeastCommonMultiple, 40_644_197_161_002),
        ];
        let (left, right) = (Integer::from(left), Integer::from(right));
        for (operation, value) in expected {
            let function = super::integer_operation(operation);
            let mut target = Integer::zero();
            // SAFETY: MP-2, MP-4; none of these divides.
            unsafe { function(&raw mut target, &raw const left, &raw const right) };
            assert_eq!(target, value, "{operation:?}");
        }
        let (left, right) = (Rational::fraction(-7, 3), Rational::fraction(5, 4));
        let expected = [
            (RationalOperation::Sum, Rational::fraction(-13, 12)),
            (RationalOperation::Difference, Rational::fraction(-43, 12)),
            (RationalOperation::Product, Rational::fraction(-35, 12)),
            (RationalOperation::Quotient, Rational::fraction(-28, 15)),
        ];
        for (operation, value) in expected {
            let function = super::rational_operation(operation);
            let mut target = Rational::zero();
            // SAFETY: MP-2, MP-4, MP-5, MP-9 -- the divisor 5/4 is not zero.
            unsafe { function(&raw mut target, &raw const left, &raw const right) };
            assert_eq!(target, value, "{operation:?}");
        }
    }

    /// Each operation with its target as an operand too gives what it gives
    /// into a value apart.
    ///
    /// Verifies: MP-4, REQ-NUM-6. Technique: partition, metamorphic. Oracle: relation.
    #[test]
    fn an_operation_in_place_is_the_one_on_a_copy_mp_4() {
        use super::{IntegerOperation, RationalOperation};
        let operations = [
            IntegerOperation::Sum,
            IntegerOperation::Difference,
            IntegerOperation::Product,
            IntegerOperation::And,
            IntegerOperation::Or,
            IntegerOperation::ExclusiveOr,
            IntegerOperation::GreatestCommonDivisor,
            IntegerOperation::LeastCommonMultiple,
        ];
        let left = Integer::from(-123_456_789_i64);
        let right = Integer::from(987_654_i64);
        for operation in operations {
            let mut apart = Integer::zero();
            super::integer_combine(&mut apart, &left, operation, &right);
            let mut in_place = left.clone();
            super::integer_combine_in_place(&mut in_place, operation, &right);
            assert_eq!(apart, in_place, "{operation:?}");
        }
        let mut remainder = Integer::from(17);
        super::integer_remove(&mut remainder, &Integer::from(17));
        assert_eq!(remainder, 1);
        let (left, right) = (Rational::fraction(-7, 3), Rational::fraction(5, 4));
        for operation in [
            RationalOperation::Sum,
            RationalOperation::Difference,
            RationalOperation::Product,
            RationalOperation::Quotient,
        ] {
            let mut apart = Rational::zero();
            super::rational_combine(&mut apart, &left, operation, &right);
            let mut in_place = left.clone();
            super::rational_combine_in_place(&mut in_place, operation, &right);
            assert_eq!(apart, in_place, "{operation:?}");
        }
        let mut negative = Float::from(1.5);
        super::float_negate(&mut negative);
        assert_eq!(negative.to_f64(), -1.5);
    }

    /// A text written in every radix fits the buffer the manuals ask for and
    /// is read back up to its NUL, at the length `mpz_sizeinbase` says.
    ///
    /// Verifies: MP-6, REQ-NUM-6. Technique: boundary. Oracle: specification.
    #[test]
    fn a_text_is_read_to_its_nul_and_written_within_its_buffer_mp_6() {
        let huge = Integer::power_of_two(4_000);
        let negative = -&huge;
        for radix in 2..=36u8 {
            // `mpz_sizeinbase` is exact for a power of two and may be one
            // too many for any other radix: the buffer has room for both.
            let text = super::integer_text(&negative, radix);
            let digits = super::integer_digits(&huge, radix);
            assert!(text.starts_with('-'));
            assert!((digits..=digits + 1).contains(&text.len()), "radix {radix}");
            if radix.is_power_of_two() {
                assert_eq!(text.len(), digits + 1);
            }
        }
        assert_eq!(super::integer_text(&Integer::zero(), 10), "0");
        // The smallest float MPFR writes still fits the buffer of seven
        // bytes the manual asks for.
        let one_bit = Float::from(1u32).rounded(1);
        assert_eq!(
            super::float_hexadecimal_digits(&one_bit),
            ("1".to_owned(), 1)
        );
        let negative_float = Float::from(-0.75);
        assert_eq!(super::float_hexadecimal_digits(&negative_float).1, 0);
    }

    /// The exponent of zero, an infinity and NaN, and the unsigned floor of
    /// NaN, are none, and MPFR is asked only of the others.
    ///
    /// Verifies: MP-7, REQ-NUM-6. Technique: partition. Oracle: specification.
    #[test]
    fn an_exponent_and_an_unsigned_floor_are_asked_only_of_what_has_one_mp_7() {
        assert_eq!(Float::new(8).exponent(), None);
        assert_eq!(Float::from(f64::INFINITY).rounded(8).exponent(), None);
        assert_eq!(Float::from(f64::NAN).rounded(8).exponent(), None);
        assert_eq!(Float::from(4).exponent(), Some(3));
        assert_eq!(Float::from(f64::NAN).rounded(8).floor_to_u32(), None);
        assert_eq!(Float::from(-3).floor_to_u32(), Some(0));
    }

    /// A value read from eight threads at once gives what one thread reads,
    /// and a value moved to another thread and back keeps its value.
    ///
    /// Verifies: MP-8, REQ-NUM-6. Technique: scenario. Oracle: relation.
    #[test]
    fn values_move_between_threads_and_are_read_from_several_at_once_mp_8() {
        let shared = Complex::with_rounded_parts(256, &Float::pi(256), &Float::from(-1));
        let serial = shared.exponential(256).to_owned_text();
        let found = thread::scope(|scope| {
            let workers: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| shared.exponential(256).to_owned_text()))
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap_or_default())
                .collect::<Vec<_>>()
        });
        assert!(found.iter().all(|text| *text == serial));
        let moved = Integer::from(42);
        let back = thread::spawn(move || moved).join().unwrap_or_default();
        assert_eq!(back, 42);
    }

    impl Complex {
        /// Both parts' exact texts.
        fn to_owned_text(&self) -> String {
            format!("{self:?}")
        }
    }

    /// A thread that made a float is marked to free MPFR's caches as it
    /// ends.
    ///
    /// Verifies: MP-8, REQ-NUM-6. Technique: scenario. Oracle: specification.
    #[test]
    fn a_thread_that_made_a_float_frees_its_caches_as_it_ends_mp_8() {
        // A thread that panicked gives zeros, which the assertions refuse.
        let (at_end, precision, value) = thread::spawn(|| {
            // Pi and the Bernoulli numbers of lgamma are what MPFR caches.
            let pi = Float::pi(10_000);
            let mut logarithm = Float::not_a_number(256);
            super::float_logarithm_of_absolute_gamma(&mut logarithm, &Float::from(0.5));
            let at_end = super::THREAD_CACHES.with(|mark| mark.0 as usize);
            (at_end, pi.precision(), logarithm.to_f64())
        })
        .join()
        .unwrap_or_default();
        assert_eq!(precision, 10_000);
        assert!((value - 0.572_364_942_924_7).abs() < 1e-12, "{value}");
        assert_eq!(at_end, super::free_thread_caches as fn() as usize);
    }

    /// Verifies: REQ-NUM-6. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_mark_calls_its_function_once_as_its_thread_ends() {
        static ENDED: AtomicUsize = AtomicUsize::new(0);
        fn ended() {
            ENDED.fetch_add(1, Ordering::SeqCst);
        }
        thread_local! {
            static MARK: super::AtThreadEnd = const { super::AtThreadEnd(ended) };
        }
        let marked = thread::spawn(|| {
            MARK.with(|_| ());
            ENDED.load(Ordering::SeqCst)
        })
        .join();
        // A join returns once the thread has ended, its thread-locals
        // destroyed.
        assert_eq!(marked.ok(), Some(0));
        assert_eq!(ENDED.load(Ordering::SeqCst), 1);
    }

    /// The MPFR linked was built with its flags and caches per thread and no
    /// cache shared.
    ///
    /// Verifies: MP-8, REQ-NUM-6. Technique: decision-table. Oracle: specification.
    #[test]
    fn mpfr_keeps_its_flags_and_caches_per_thread_and_shares_none_mp_8() {
        // SAFETY: MP-1 -- the function takes nothing and says how the
        // library was built.
        let thread_local = unsafe { super::mpfr_buildopt_tls_p() };
        // SAFETY: MP-1 -- as `mpfr_buildopt_tls_p`.
        let shared_cache = unsafe { super::mpfr_buildopt_sharedcache_p() };
        let built = (thread_local, shared_cache);
        assert_ne!(built.0, 0, "MPFR keeps its flags and caches per thread");
        assert_eq!(built.1, 0, "MPFR shares no cache between threads");
        assert!(super::thread_safe(built.0, built.1));
        assert!(super::thread_safe(1, 0));
        assert!(!super::thread_safe(0, 0));
        assert!(!super::thread_safe(1, 1));
        assert!(!super::thread_safe(0, 1));
        super::refuse_unless_thread_safe(built.0, built.1);
    }

    /// Verifies: REQ-NUM-6. Technique: decision-table. Oracle: specification.
    #[test]
    #[should_panic(expected = "MPFR keeps its flags and caches per thread and shares none (MP-8)")]
    fn an_mpfr_that_shares_its_caches_between_threads_is_refused_mp_8() {
        super::refuse_unless_thread_safe(1, 1);
    }

    /// Verifies: REQ-NUM-6. Technique: decision-table. Oracle: specification.
    #[test]
    #[should_panic(expected = "MPFR keeps its flags and caches per thread and shares none (MP-8)")]
    fn an_mpfr_without_thread_local_storage_is_refused_mp_8() {
        super::refuse_unless_thread_safe(0, 0);
    }

    /// Verifies: MP-10, REQ-NUM-6, REQ-NUM-13. Technique: boundary. Oracle: specification.
    ///
    /// The exponent range is MPFR's default before and after the one call
    /// that widens it, and within that call a power of two far beyond the
    /// default range is exact: `acosh(2^(2^31))` is `(2^31 + 1) ln 2` but
    /// for less than `4^-(2^31)`, and `acos(-2^-(2^31))` is `pi/2` but for
    /// `2^-(2^31)`, each rounded to 64 bits; in the default range the same
    /// power would be an infinity and a zero.
    #[test]
    fn a_power_of_two_beyond_the_default_range_is_exact_in_its_one_widened_call_mp_10() {
        let default = super::exponent_range;
        let defaults: (c_long, c_long) = (1 - (1 << 30), (1 << 30) - 1);
        assert_eq!(default(), defaults);
        let exponent: i64 = 1 << 31;
        let mut hyperbolic = Float::not_a_number(64);
        super::float_of_power_of_two(
            &mut hyperbolic,
            super::PowerOfTwoFunction::InverseHyperbolicCosine,
            false,
            exponent,
        );
        assert_eq!(default(), defaults);
        let logarithm_of_two = Float::from(2u32).natural_logarithm(192);
        let expected = Float::from(exponent + 1)
            .product(&logarithm_of_two, 192)
            .rounded(64);
        assert_eq!(hyperbolic.to_hexadecimal(), expected.to_hexadecimal());
        let mut angle = Float::not_a_number(64);
        super::float_of_power_of_two(
            &mut angle,
            super::PowerOfTwoFunction::InverseCosine,
            true,
            -exponent,
        );
        assert_eq!(default(), defaults);
        let quarter_turn = Float::pi(64).scaled_by_power_of_two(-1, 64);
        assert_eq!(angle.to_hexadecimal(), quarter_turn.to_hexadecimal());
    }

    /// A computation of [`super::float_in_widened_range`]: the power of two
    /// its first operand's value names, rounded to the precision, with the
    /// direction its second operand's sign names -- what a function's result
    /// beside the default range and its rounding would be.
    fn power_named(
        exponent: &Float,
        direction: &Float,
        precision: u32,
    ) -> (Float, std::cmp::Ordering) {
        let exponent = exponent
            .to_integer()
            .and_then(|value| value.to_i64())
            .unwrap_or_default();
        let direction = direction.sign().unwrap_or(std::cmp::Ordering::Equal);
        (Float::power_of_two(precision, exponent), direction)
    }

    /// A computation of [`super::float_in_widened_range`] that panics.
    fn panicking(_: &Float, _: &Float, _: u32) -> (Float, std::cmp::Ordering) {
        panic!("a computation that ends by a panic");
    }

    /// Verifies: MP-10, REQ-NUM-1, REQ-NUM-13. Technique: boundary. Oracle: specification.
    ///
    /// A widened computation's result beyond the default range comes back
    /// as MPFR brings its own (its manual, 4.5): `2^(2^31)` an infinity,
    /// `2^-(2^31)` zero, and half the least float, `2^(EMIN - 2)`, zero where
    /// it was rounded up from the value and the least float where it was
    /// rounded down -- a value above that half; the range is the default one
    /// after each, and after a computation that panics.
    #[test]
    fn a_widened_computation_comes_back_into_the_default_range_as_mpfr_brings_its_own_mp_10() {
        let default = super::exponent_range;
        let defaults: (c_long, c_long) = (1 - (1 << 30), (1 << 30) - 1);
        let least = Float::power_of_two(53, -(1 << 30));
        let half_least: i64 = -(1 << 30) - 1;
        let cases = [
            (1_i64 << 31, 1, "@Inf@".to_owned()),
            (-(1_i64 << 31), -1, "0".to_owned()),
            (half_least, 1, "0".to_owned()),
            (half_least, -1, least.to_hexadecimal()),
            (-5, 0, Float::power_of_two(53, -5).to_hexadecimal()),
        ];
        for (exponent, direction, expected) in cases {
            let value = super::float_in_widened_range(
                power_named,
                &Float::from(exponent),
                &Float::from(direction),
                53,
            );
            assert_eq!(
                value.to_hexadecimal(),
                expected,
                "2^{exponent}, {direction}"
            );
            assert_eq!(default(), defaults);
        }
        let unwound = std::panic::catch_unwind(|| {
            super::float_in_widened_range(panicking, &Float::new(1), &Float::new(1), 1)
        });
        assert!(unwound.is_err());
        assert_eq!(default(), defaults);
    }

    /// Every function GMP divides in refuses a zero divisor before the call.
    ///
    /// Verifies: MP-5, REQ-NUM-6, REQ-NUM-2. Technique: boundary. Oracle: specification.
    #[test]
    fn a_zero_divisor_never_reaches_gmp_mp_5() {
        let attempts: [fn(); 9] = [
            || super::integer_quotient(&mut Integer::zero(), &Integer::from(1), &Integer::zero()),
            || super::integer_remainder(&mut Integer::zero(), &Integer::from(1), &Integer::zero()),
            || {
                super::integer_inverse(&mut Integer::zero(), &Integer::from(1), &Integer::zero());
            },
            || {
                let (base, exponent) = (Integer::from(2), Integer::from(3));
                super::integer_power_modulo(
                    &mut Integer::zero(),
                    &base,
                    &exponent,
                    &Integer::zero(),
                );
            },
            || {
                super::integer_remove(&mut Integer::from(8), &Integer::zero());
            },
            || {
                super::rational_set_fraction(
                    &mut Rational::zero(),
                    &Integer::from(1),
                    &Integer::zero(),
                );
            },
            || {
                let one = Rational::fraction(1, 1);
                super::rational_combine(
                    &mut Rational::zero(),
                    &one,
                    super::RationalOperation::Quotient,
                    &Rational::zero(),
                );
            },
            || {
                super::rational_combine_in_place(
                    &mut Rational::fraction(1, 1),
                    super::RationalOperation::Quotient,
                    &Rational::zero(),
                );
            },
            || super::rational_invert(&mut Rational::zero()),
        ];
        for (index, attempt) in attempts.into_iter().enumerate() {
            let refused = std::panic::catch_unwind(attempt);
            let message = refused.err().and_then(|payload| {
                payload
                    .downcast_ref::<&str>()
                    .map(|text| (*text).to_owned())
            });
            assert_eq!(
                message.as_deref(),
                Some("a zero divisor never reaches GMP (MP-5)"),
                "attempt {index}"
            );
        }
    }

    /// A rational made of two integers, and one made by an operation, is in
    /// its lowest terms with a positive denominator.
    ///
    /// Verifies: MP-9, REQ-NUM-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_rational_is_kept_in_its_lowest_terms_with_a_positive_denominator_mp_9() {
        let fraction = Rational::fraction(6, -4);
        assert_eq!(fraction.numerator().to_i64(), Some(-3));
        assert_eq!(fraction.denominator().to_i64(), Some(2));
        let sum = &Rational::fraction(1, 6) + &Rational::fraction(1, 3);
        assert_eq!(sum.numerator().to_i64(), Some(1));
        assert_eq!(sum.denominator().to_i64(), Some(2));
    }

    /// MPFR 4.2.2's `mpfr_can_round` to one bit, asked with `MPFR_RNDN` for
    /// both directions, answers against its definition both ways, which is
    /// why `Float::decides_rounding` answers to one bit by the definition
    /// instead: `1.25` and `1.3125` within a half say yes, though the
    /// interval's upper end rounds to `2` and its lower end below it; `1`
    /// and `2` within `2^(EXP - 4)` and `2^(EXP - 7)` say no, though both
    /// ends round back to them. The
    /// answers are pinned as MPFR gives them: a failure here means the MPFR
    /// linked changed, and the override is to be looked at again -- dropped
    /// where MPFR now answers by the definition (decision 0131, its
    /// amendment of 2026-12-25).
    ///
    /// Verifies: REQ-NUM-6. Technique: boundary. Oracle: reference.
    #[test]
    fn mpfr_s_ziv_test_answers_against_its_definition_at_one_bit() {
        let yes_where_the_ends_round_apart = [(1.25, 2), (1.3125, 2)];
        for (value, accuracy) in yes_where_the_ends_round_apart {
            assert!(
                super::float_can_round(&Float::from(value), accuracy, 1),
                "{value} within 2^(EXP - {accuracy}) at one bit"
            );
        }
        let no_where_the_ends_round_alike = [(1.0, 4), (1.0, 7), (2.0, 4), (2.0, 7)];
        for (value, accuracy) in no_where_the_ends_round_alike {
            assert!(
                !super::float_can_round(&Float::from(value), accuracy, 1),
                "{value} within 2^(EXP - {accuracy}) at one bit"
            );
        }
    }

    /// Verifies: REQ-NUM-1. Technique: differential, boundary. Oracle: reference.
    #[test]
    fn the_quotient_of_one_is_mpc_s_quotient_of_an_unsigned_one_and_of_a_float_one() {
        let samples = [
            (1.0, 0.0),
            (0.0, 0.0),
            (-0.0, 0.0),
            (0.0, -0.0),
            (3.0, 4.0),
            (-1.0e-300, 2.0e300),
            (f64::INFINITY, 1.0),
            (f64::NAN, 0.0),
            (1.0, f64::NEG_INFINITY),
        ];
        for precision in [1, 2, 7, 53, 200, 2000] {
            for (real, imaginary) in samples {
                let z = Complex::with_rounded_parts(
                    precision,
                    &Float::from(real),
                    &Float::from(imaginary),
                );
                let ours = z.reciprocal(precision);
                let mut unsigned = Complex::not_a_number(precision);
                let mut float = Complex::not_a_number(precision);
                let one = Float::from(1).rounded(precision);
                // SAFETY: MP-2, MP-4 -- initialised values, apart.
                unsafe { mpc_ui_div(&raw mut unsigned, 1, &raw const z, super::NEAREST_BOTH) };
                // SAFETY: MP-2, MP-4 -- initialised values, apart.
                unsafe {
                    mpc_fr_div(
                        &raw mut float,
                        &raw const one,
                        &raw const z,
                        super::NEAREST_BOTH,
                    )
                };
                assert_eq!(format!("{ours:?}"), format!("{unsigned:?}"));
                assert_eq!(format!("{ours:?}"), format!("{float:?}"));
            }
        }
    }

    /// Whether two results of an operation with an integer operand agree as
    /// decision 0131 says: to the bit, but where the integer is zero and the
    /// result a zero, whose sign MPFR's integer function may give otherwise
    /// -- it takes a zero integer as having no sign, where the exact operand
    /// is +0.
    fn agree(ours: &Float, mpfr: &Float, integer_is_zero: bool) -> bool {
        bits(ours) == bits(mpfr) || (integer_is_zero && ours.is_zero() && mpfr.is_zero())
    }

    /// Verifies: REQ-NUM-1. Technique: boundary. Oracle: specification.
    #[test]
    fn a_zero_integer_operand_is_unsigned_in_mpfr_and_plus_zero_here() {
        let negative_zero = -Float::new(53);
        let positive_zero = Float::new(53);
        let mut expected = Float::not_a_number(53);
        // SAFETY: MP-2, MP-4.
        unsafe {
            mpfr_add_ui(
                &raw mut expected,
                &raw const negative_zero,
                0,
                super::NEAREST,
            )
        };
        assert_eq!(bits(&expected), (53, "-0".to_owned()));
        let ours = negative_zero.sum(&Float::from(0u32), 53);
        assert_eq!(bits(&ours), (53, "0".to_owned()));
        // SAFETY: MP-2, MP-4.
        unsafe {
            mpfr_ui_sub(
                &raw mut expected,
                0,
                &raw const positive_zero,
                super::NEAREST,
            )
        };
        assert_eq!(bits(&expected), (53, "-0".to_owned()));
        let ours = Float::from(0u32).difference(&positive_zero, 53);
        assert_eq!(bits(&ours), (53, "0".to_owned()));
        assert!(agree(&ours, &expected, true));
        assert!(!agree(&ours, &expected, false));
    }

    proptest! {
        // More than the tier's count: decision 0131's claim that an exact
        // operand gives what MPFR's mixed functions give, bit for bit but
        // for the sign of a zero made with a zero integer, rests on this
        // property.
        #![proptest_config(atomos_testkit::properties::with_cases(2_000))]

        /// Verifies: REQ-NUM-1. Technique: property, differential. Oracle: reference.
        #[test]
        fn an_exact_operand_gives_what_mpfr_s_integer_and_double_functions_give(
            value in double(),
            integer in prop_oneof![Just(0i64), any::<i64>()],
            unsigned in prop_oneof![Just(0u32), any::<u32>()],
            divisor in double(),
            shift in 0u32..3_000,
            source in 1u32..300,
            target in 1u32..300,
        ) {
            let x = Float::from(value).rounded(source);
            let mut expected = Float::not_a_number(target);
            // with_val(precision, integer): mpfr_set_si.
            // SAFETY: MP-2, MP-4.
            unsafe { mpfr_set_si(&raw mut expected, integer, super::NEAREST) };
            prop_assert_eq!(bits(&Float::from(integer).rounded(target)), bits(&expected));
            // with_val(precision, double): mpfr_set_d.
            // SAFETY: MP-2, MP-4.
            unsafe { mpfr_set_d(&raw mut expected, value, super::NEAREST) };
            prop_assert_eq!(bits(&Float::from(value).rounded(target)), bits(&expected));
            let natural = Float::from(unsigned);
            // x + n: mpfr_add_ui.
            // SAFETY: MP-2, MP-4.
            unsafe { mpfr_add_ui(&raw mut expected, &raw const x, c_ulong::from(unsigned), super::NEAREST) };
            prop_assert!(agree(&x.sum(&natural, target), &expected, unsigned == 0));
            // n - x: mpfr_ui_sub.
            // SAFETY: MP-2, MP-4.
            unsafe { mpfr_ui_sub(&raw mut expected, c_ulong::from(unsigned), &raw const x, super::NEAREST) };
            prop_assert!(agree(&natural.difference(&x, target), &expected, unsigned == 0));
            // x * n: mpfr_mul_ui.
            // SAFETY: MP-2, MP-4.
            unsafe { mpfr_mul_ui(&raw mut expected, &raw const x, c_ulong::from(unsigned), super::NEAREST) };
            prop_assert!(agree(&x.product(&natural, target), &expected, unsigned == 0));
            // x / n: mpfr_div_si.
            // SAFETY: MP-2, MP-4.
            unsafe { mpfr_div_si(&raw mut expected, &raw const x, integer, super::NEAREST) };
            prop_assert!(agree(&x.quotient(&Float::from(integer), target), &expected, integer == 0));
            // x / d: mpfr_div_d.
            // SAFETY: MP-2, MP-4.
            unsafe { mpfr_div_d(&raw mut expected, &raw const x, divisor, super::NEAREST) };
            prop_assert_eq!(bits(&x.quotient(&Float::from(divisor), target)), bits(&expected));
            // 1 / x: mpfr_ui_div.
            // SAFETY: MP-2, MP-4.
            unsafe { mpfr_ui_div(&raw mut expected, 1, &raw const x, super::NEAREST) };
            prop_assert_eq!(bits(&x.reciprocal(target)), bits(&expected));
            // x ^ n for an integer n: mpfr_pow_z.
            let exponent = Integer::from(integer % 4_000);
            // SAFETY: MP-2, MP-4.
            unsafe { mpfr_pow_z(&raw mut expected, &raw const x, &raw const exponent, super::NEAREST) };
            prop_assert_eq!(bits(&x.power_by_integer(integer % 4_000, target)), bits(&expected));
            // x >> k and x << k: mpfr_div_2ui and mpfr_mul_2ui.
            // SAFETY: MP-2, MP-4.
            unsafe { mpfr_div_2ui(&raw mut expected, &raw const x, c_ulong::from(shift), super::NEAREST) };
            prop_assert_eq!(bits(&x.scaled_by_power_of_two(-i64::from(shift), target)), bits(&expected));
            // SAFETY: MP-2, MP-4.
            unsafe { mpfr_mul_2ui(&raw mut expected, &raw const x, c_ulong::from(shift), super::NEAREST) };
            prop_assert_eq!(bits(&x.scaled_by_power_of_two(i64::from(shift), target)), bits(&expected));
        }
    }

    /// Verifies: MP-10, REQ-NUM-6. Technique: boundary. Oracle: specification.
    ///
    /// The exponent range is MPFR's default before and after the one call
    /// that widens it, and within that call a square beyond the default
    /// range either way is exact. Of `x = 2^-(2^29 + 1)`, `x^2 =
    /// 2^-(2^30 + 2)` lies below the least float of the default range by
    /// more than half of it, where it would round to zero and `(1 - x^2) /
    /// 2` would come out exactly one half; taken exactly, the complement is
    /// not exact at 85 bits, and the angle `atan2(x, (1 - x^2) / 2)` is `2x`
    /// rounded. Of `x = 2^(2^29 + 1)`, `x^2 = 2^(2^30 + 2)` lies above the
    /// greatest, where it would be an infinity and the complement exactly
    /// one; taken exactly, `(1 - x^2) / 2` is not exact at 85 bits either.
    #[test]
    fn squares_beyond_the_default_range_are_exact_in_its_one_widened_call_mp_10() {
        let range = super::exponent_range;
        let defaults: (c_long, c_long) = (1 - (1 << 30), (1 << 30) - 1);
        assert_eq!(range(), defaults);
        let tiny = Float::power_of_two(53, -(1 << 29) - 1);
        let z = Complex::from_parts(tiny, Float::new(53));
        let mut angle = Float::not_a_number(53);
        let exact =
            super::float_argument_of_complement(&mut angle, &z, super::ComplexPart::Real, 85);
        assert_eq!(range(), defaults);
        assert!(!exact);
        assert_eq!(
            angle.to_hexadecimal(),
            Float::power_of_two(53, -(1 << 29)).to_hexadecimal()
        );
        let huge = Complex::from_parts(Float::power_of_two(53, (1 << 29) + 1), Float::new(53));
        let exact = super::float_argument_of_complement(
            &mut angle,
            &huge,
            super::ComplexPart::Imaginary,
            85,
        );
        assert_eq!(range(), defaults);
        assert!(!exact);
        assert_eq!(angle.to_hexadecimal(), Float::pi(53).to_hexadecimal());
    }

    /// Verifies: REQ-NUM-1. Technique: partition. Oracle: specification.
    ///
    /// `part` names the very part `real` and `imaginary` give, as
    /// `mpc_realref` and `mpc_imagref` do: the one choice the angle's
    /// functions make of a part, whose two values give two different parts.
    #[test]
    fn a_complex_part_named_is_the_real_or_the_imaginary_one() {
        let z = Complex::from_parts(Float::from(2u32), Float::from(3u32));
        assert!(std::ptr::eq(z.part(super::ComplexPart::Real), z.real()));
        assert!(std::ptr::eq(
            z.part(super::ComplexPart::Imaginary),
            z.imaginary()
        ));
        assert_ne!(
            z.part(super::ComplexPart::Real).to_hexadecimal(),
            z.part(super::ComplexPart::Imaginary).to_hexadecimal()
        );
    }

    /// Verifies: REQ-NUM-1. Technique: boundary. Oracle: observation.
    ///
    /// MPC 1.3.1 misrounds the angle of the inverse tangent and of the
    /// inverse hyperbolic tangent where its bound misses an `atan2` near
    /// `pi` (the module `inverse_tangent` says where): of `z = 49663/256 +
    /// 37541/2048 i` at 7 bits `mpc_atanh` gives the imaginary part
    /// `0x1.9p+0`, and `mpc_atan` of `iz` the real part `-0x1.9p+0`, where
    /// the value rounds to `0x1.94p+0` (mpmath; the found rows of the
    /// table). Pinned as MPC gives it, the breaker of those rows: the
    /// crate's value without its own way is MPC's, which they refuse, and
    /// with it the table's. A red pin -- at the switch to MPC 1.4.1
    /// (roadmap M24.18) or a later MPC -- says only that this one case
    /// rounds right: the loop's growth of precision alone moves it, and
    /// 1.4.1 changed only that. It means reading the bound of `src/atan.c`
    /// again; the crate's way goes only once MPC counts the roundings of
    /// both `atan2`s, `ulp(b)` and `ulp(d)`, in its `err`.
    #[test]
    fn mpc_misrounds_the_angle_of_the_inverse_tangent_which_the_crate_takes_its_own_way() {
        let part = |text: &str| {
            Float::read(text, 17)
                .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
        };
        let z = Complex::from_parts(part("c.1ff@1"), part("1.254a@1"));
        let turned = Complex::from_parts(part("-1.254a@1"), part("c.1ff@1"));
        let mut by_mpc = Complex::not_a_number(7);
        super::complex_apply(
            &mut by_mpc,
            super::ComplexFunction::InverseHyperbolicTangent,
            &z,
        );
        assert_eq!(by_mpc.imaginary().to_hexadecimal(), "1.90@0");
        let ours = z.inverse_hyperbolic_tangent(7);
        assert_eq!(ours.imaginary().to_hexadecimal(), "1.94@0");
        assert_eq!(ours.real().to_hexadecimal(), by_mpc.real().to_hexadecimal());
        super::complex_apply(&mut by_mpc, super::ComplexFunction::InverseTangent, &turned);
        assert_eq!(by_mpc.real().to_hexadecimal(), "-1.90@0");
        let ours = turned.inverse_tangent(7);
        assert_eq!(ours.real().to_hexadecimal(), "-1.94@0");
        assert_eq!(
            ours.imaginary().to_hexadecimal(),
            by_mpc.imaginary().to_hexadecimal()
        );
    }
}
