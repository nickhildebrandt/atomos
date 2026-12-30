// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/sha.rs`; changed by atomos as the crate's
//! `ATTRIBUTION.md` says file by file.
//!
//! The SHA family of FIPS 180-4: the digest of bytes in one call, and
//! SHA-256 taken in parts -- one code path, OpenSSL's digest context
//! (`EVP_MD_CTX`) over the digest fetched once for the program
//! ([`crate::md`]); never the `SHA256_CTX` functions OpenSSL 3.0
//! deprecated, nor the one-shot `SHA256`, which fetches the digest by name
//! at every call (`EVP_Q_digest`).
//!
//! A digest in one call ([`sha256`], [`Sha256::fed`] and their kin) takes
//! the context its thread keeps for the algorithm, and leaves it started
//! again, as [`Sha256::finish_reset`] does: a digest context and the
//! provider's state of it are made once a thread and an algorithm, not
//! made and freed at every call -- two allocations and their release, and
//! the provider's start of a context -- and what stays on the thread
//! between two calls is the algorithm's initial state, nothing of the
//! bytes a call was given (`EVP_DigestInit_ex` starts it anew).
//!
//! ```
//! use atomos_openssl::sha::{Sha256, sha256};
//!
//! let mut parts = Sha256::new();
//! parts.update(b"Hello, ");
//! parts.update(b"world");
//! assert_eq!(parts.finish(), sha256(b"Hello, world"));
//! ```

use std::cell::Cell;
use std::fmt;
use std::ptr;

use crate::md::Algorithm;
use crate::raw::foreign::{ForeignType, foreign_type_and_impl_send_sync};
use crate::raw::sys as ffi;

/// `EVP_DigestInit_ex()`, `EVP_DigestUpdate()` and `EVP_DigestFinal_ex()`
/// (`openssl/evp.h`): the SHA-1 digest of `data`: for the formats that name it,
/// such as an OpenPGP v4 key's fingerprint; never a new signature's digest.
///
/// # Panics
///
/// Where the library loads no provider of the digest: a broken
/// installation, which no atomos system is.
#[doc(alias = "EVP_DigestInit_ex")]
#[doc(alias = "EVP_DigestUpdate")]
#[doc(alias = "EVP_DigestFinal_ex")]
#[inline]
#[must_use]
pub fn sha1(data: &[u8]) -> [u8; 20] {
    once(Algorithm::Sha1, |parts| parts.taken(data))
}

/// `EVP_DigestInit_ex()`, `EVP_DigestUpdate()` and `EVP_DigestFinal_ex()`
/// (`openssl/evp.h`): the SHA-224 digest of `data`.
///
/// # Panics
///
/// Where the library loads no provider of the digest: a broken
/// installation, which no atomos system is.
#[doc(alias = "EVP_DigestInit_ex")]
#[doc(alias = "EVP_DigestUpdate")]
#[doc(alias = "EVP_DigestFinal_ex")]
#[inline]
#[must_use]
pub fn sha224(data: &[u8]) -> [u8; 28] {
    once(Algorithm::Sha224, |parts| parts.taken(data))
}

/// `EVP_DigestInit_ex()`, `EVP_DigestUpdate()` and `EVP_DigestFinal_ex()`
/// (`openssl/evp.h`): the SHA-256 digest of `data`.
///
/// # Panics
///
/// Where the library loads no provider of the digest: a broken
/// installation, which no atomos system is.
#[doc(alias = "EVP_DigestInit_ex")]
#[doc(alias = "EVP_DigestUpdate")]
#[doc(alias = "EVP_DigestFinal_ex")]
#[inline]
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    once(Algorithm::Sha256, |parts| parts.taken(data))
}

/// `EVP_DigestInit_ex()`, `EVP_DigestUpdate()` and `EVP_DigestFinal_ex()`
/// (`openssl/evp.h`): the SHA-384 digest of `data`.
///
/// # Panics
///
/// Where the library loads no provider of the digest: a broken
/// installation, which no atomos system is.
#[doc(alias = "EVP_DigestInit_ex")]
#[doc(alias = "EVP_DigestUpdate")]
#[doc(alias = "EVP_DigestFinal_ex")]
#[inline]
#[must_use]
pub fn sha384(data: &[u8]) -> [u8; 48] {
    once(Algorithm::Sha384, |parts| parts.taken(data))
}

/// `EVP_DigestInit_ex()`, `EVP_DigestUpdate()` and `EVP_DigestFinal_ex()`
/// (`openssl/evp.h`): the SHA-512 digest of `data`.
///
/// # Panics
///
/// Where the library loads no provider of the digest: a broken
/// installation, which no atomos system is.
#[doc(alias = "EVP_DigestInit_ex")]
#[doc(alias = "EVP_DigestUpdate")]
#[doc(alias = "EVP_DigestFinal_ex")]
#[inline]
#[must_use]
pub fn sha512(data: &[u8]) -> [u8; 64] {
    once(Algorithm::Sha512, |parts| parts.taken(data))
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::EVP_MD_CTX;
    fn drop = ffi::EVP_MD_CTX_free;

    /// A digest context, owned: the state of a digest taken in parts.
    pub(crate) struct MdCtx;
    /// A digest context, borrowed.
    pub(crate) struct MdCtxRef;
}

/// The message of a failure a digest of OpenSSL's default provider can
/// only meet when memory runs out: its update and its end cannot fail
/// otherwise (FIPS 180-4 takes any input), and its start fails only where
/// it cannot allocate its state.
const OUT_OF_MEMORY: &str = "OpenSSL could not allocate a digest's state: out of memory";

thread_local! {
    /// The context this thread keeps of each algorithm for its digests in
    /// one call ([`once`]), at the algorithm's place
    /// ([`Algorithm::index`]): none until the thread's first digest of it,
    /// then that digest's, started again. Freed when the thread ends.
    static KEPT: [Cell<Option<MdCtx>>; Algorithm::KINDS] =
        const { [const { Cell::new(None) }; Algorithm::KINDS] };
}

/// The digest under `algorithm`, whose digests are `N` bytes long, of what
/// `feed` takes into a digest of nothing yet, in one call: on the context
/// the thread keeps of the algorithm ([`KEPT`]), taken from its place for
/// the call -- so that a digest `feed` asks for itself takes a context of
/// its own -- or, where it keeps none, on one made anew; ended, started
/// again (`EVP_DigestInit_ex`, as [`Parts::finish_reset`] does), and put in
/// its place for the thread's next. Where the thread's storage is gone --
/// a digest asked for by another value's destructor as the thread ends --
/// the context is freed instead.
///
/// # Panics
///
/// As [`Parts::new`] and [`Parts::finish`] say.
fn once<const N: usize>(algorithm: Algorithm, feed: impl FnOnce(Parts<N>) -> Parts<N>) -> [u8; N] {
    let place = algorithm.index();
    let kept = KEPT.try_with(|kept| kept[place].take()).ok().flatten();
    let mut parts = feed(kept.map_or_else(|| Parts::new(algorithm), Parts));
    let digest = parts.finish_reset();
    let _ = KEPT.try_with(move |kept| kept[place].set(Some(parts.0)));
    digest
}

/// A context made anew (`EVP_MD_CTX_new`).
///
/// # Panics
///
/// Where OpenSSL cannot allocate it.
fn context() -> MdCtx {
    crate::raw::init_crypto();
    // SAFETY: OS-2: initialised above, libcrypto being all a digest reaches. OS-4: the pointer is checked for
    // null before it is owned, and `new` hands its one reference over.
    let made = unsafe { ffi::EVP_MD_CTX_new() };
    assert!(!made.is_null(), "{OUT_OF_MEMORY}");
    // SAFETY: OS-4, OS-5: the context's one reference, owned once.
    unsafe { MdCtx::from_ptr(made) }
}

/// A digest of `N` bytes taken in parts: the one code path of this
/// module's one-shot functions and of [`Sha256`] (`EVP_DigestInit_ex`,
/// `EVP_DigestUpdate`, `EVP_DigestFinal_ex` over the digest fetched once).
struct Parts<const N: usize>(MdCtx);

impl<const N: usize> Parts<N> {
    /// A digest of nothing yet under `algorithm`, whose digests are `N`
    /// bytes long.
    ///
    /// # Panics
    ///
    /// Where OpenSSL cannot allocate its state, or offers no such digest.
    fn new(algorithm: Algorithm) -> Self {
        let digest = algorithm.offered();
        let state = context();
        // SAFETY: OS-3: the fetched digest lives as long as the program; the
        // context is live and ours; a null engine is OpenSSL 3's only one.
        let started = unsafe { ffi::EVP_DigestInit_ex(state.as_ptr(), digest, ptr::null_mut()) };
        assert_eq!(started, 1, "{OUT_OF_MEMORY}");
        Parts(state)
    }

    /// Takes `data` in, after what was taken before.
    ///
    /// # Panics
    ///
    /// Never for a digest [`Parts::new`] started: OpenSSL's answer is held
    /// to its success all the same, so that a broken library cannot leave a
    /// digest of nothing behind.
    fn update(&mut self, data: &[u8]) {
        let (bytes, length) = (data.as_ptr().cast(), data.len());
        // SAFETY: OS-3: the context is this value's, borrowed mutably. OS-6:
        // OpenSSL reads `data` as its length.
        let taken = unsafe { ffi::EVP_DigestUpdate(self.0.as_ptr(), bytes, length) };
        // A SHA digest's update takes any input: an answer of 0 would be a
        // context that was never started, which `new` rules out.
        assert_eq!(taken, 1, "a started digest takes any input");
    }

    /// `self`, `data` taken in.
    fn taken(mut self, data: &[u8]) -> Self {
        self.update(data);
        self
    }

    /// The digest of everything taken in, the context started again on the
    /// same digest (`EVP_DigestFinal_ex`, then `EVP_DigestInit_ex` with no
    /// digest named, which keeps the context's): a digest of nothing yet,
    /// with no context made or freed.
    ///
    /// # Panics
    ///
    /// Never for a digest [`Parts::new`] started whose digests are `N`
    /// bytes, as for [`Parts::update`].
    fn finish_reset(&mut self) -> [u8; N] {
        let digest = self.ended();
        let context = self.0.as_ptr();
        // SAFETY: OS-3: the context is this value's, borrowed mutably, and
        // holds the digest `new` started it with, which a null digest asks
        // OpenSSL to keep; a null engine is OpenSSL 3's only one.
        let started = unsafe { ffi::EVP_DigestInit_ex(context, ptr::null(), ptr::null_mut()) };
        assert_eq!(started, 1, "{OUT_OF_MEMORY}");
        digest
    }

    /// The digest of everything taken in.
    ///
    /// # Panics
    ///
    /// Never for a digest [`Parts::new`] started whose digests are `N`
    /// bytes, as for [`Parts::update`].
    fn finish(mut self) -> [u8; N] {
        self.ended()
    }

    /// The digest of everything taken in (`EVP_DigestFinal_ex`), the context
    /// left ended.
    ///
    /// # Panics
    ///
    /// As [`Parts::finish`] says.
    fn ended(&mut self) -> [u8; N] {
        let mut digest = [0_u8; N];
        let mut length = 0;
        // SAFETY: OS-3: the context is this value's, borrowed mutably. OS-6:
        // OpenSSL writes the algorithm's digest, `N` bytes, which `digest`
        // holds, and says how many in `length`.
        let ended = unsafe {
            ffi::EVP_DigestFinal_ex(self.0.as_ptr(), digest.as_mut_ptr(), &raw mut length)
        };
        assert!(
            ended == 1 && usize::try_from(length) == Ok(N),
            "a started digest ends in its {N} bytes"
        );
        digest
    }
}

/// A SHA-256 digest taken in parts (`EVP_DigestInit_ex`,
/// `EVP_DigestUpdate`, `EVP_DigestFinal_ex` over SHA-256 fetched once); a
/// clone continues from where it was cloned (`EVP_MD_CTX_copy_ex`).
///
/// Its functions answer no error: SHA-256 takes any input, and what can
/// fail is the allocation of its state, which panics, as an allocation of
/// Rust's own aborts, and a library that offers no SHA-256 at all, which
/// panics as a broken installation.
pub struct Sha256(Parts<32>);

impl Default for Sha256 {
    #[inline]
    fn default() -> Sha256 {
        Sha256::new()
    }
}

impl fmt::Debug for Sha256 {
    /// By its name alone: its state is of what it was given.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Sha256")
    }
}

impl Clone for Sha256 {
    /// A digest that continues from where this one is.
    ///
    /// # Panics
    ///
    /// Where OpenSSL cannot allocate the copy's state.
    fn clone(&self) -> Sha256 {
        let copy = context();
        // SAFETY: OS-3: both contexts are live for the call, the copy ours
        // alone; OpenSSL copies the state into it.
        let copied = unsafe { ffi::EVP_MD_CTX_copy_ex(copy.as_ptr(), (self.0).0.as_ptr()) };
        assert_eq!(copied, 1, "{OUT_OF_MEMORY}");
        Sha256(Parts(copy))
    }
}

impl Sha256 {
    /// `EVP_MD_CTX_new()` and `EVP_DigestInit_ex()` (`openssl/evp.h`): a digest
    /// of nothing yet.
    ///
    /// # Panics
    ///
    /// Where OpenSSL cannot allocate its state, or offers no SHA-256.
    #[doc(alias = "EVP_MD_CTX_new")]
    #[doc(alias = "EVP_DigestInit_ex")]
    #[inline]
    #[must_use]
    pub fn new() -> Sha256 {
        Sha256(Parts::new(Algorithm::Sha256))
    }

    /// `EVP_DigestInit_ex()`, `EVP_DigestUpdate()` and `EVP_DigestFinal_ex()`
    /// (`openssl/evp.h`): the digest of what `feed` takes into a digest of
    /// nothing yet, in one call -- several pieces, as [`sha256`] takes one --
    /// on the context the thread keeps for SHA-256 (the module's
    /// introduction).
    ///
    /// # Panics
    ///
    /// Where OpenSSL cannot allocate its state, or offers no SHA-256, as
    /// for [`Sha256::new`].
    #[doc(alias = "EVP_DigestInit_ex")]
    #[doc(alias = "EVP_DigestUpdate")]
    #[doc(alias = "EVP_DigestFinal_ex")]
    #[inline]
    #[must_use]
    pub fn fed(feed: impl FnOnce(&mut Sha256)) -> [u8; 32] {
        once(Algorithm::Sha256, |parts| {
            let mut digest = Sha256(parts);
            feed(&mut digest);
            digest.0
        })
    }

    /// `EVP_DigestUpdate()` (`openssl/evp.h`): takes `data` in, after what was
    /// taken before.
    ///
    /// # Panics
    ///
    /// Never for a digest [`Sha256::new`] started: OpenSSL's answer is
    /// held to its success all the same, so that a broken library cannot
    /// leave a digest of nothing behind.
    #[doc(alias = "EVP_DigestUpdate")]
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// `EVP_DigestFinal_ex()` (`openssl/evp.h`): the digest of everything taken
    /// in.
    ///
    /// # Panics
    ///
    /// Never for a digest [`Sha256::new`] started, as for
    /// [`Sha256::update`].
    #[doc(alias = "EVP_DigestFinal_ex")]
    #[inline]
    #[must_use]
    pub fn finish(self) -> [u8; 32] {
        self.0.finish()
    }

    /// `EVP_DigestFinal_ex()` and `EVP_DigestInit_ex()` (`openssl/evp.h`): the
    /// digest of everything taken in, and the digest started again, of
    /// nothing yet -- on the context it holds, with none made or freed: the
    /// way a caller that digests many short inputs in turn (a verity tree's
    /// blocks) keeps one context for all of them.
    ///
    /// # Panics
    ///
    /// Never for a digest [`Sha256::new`] started, as for
    /// [`Sha256::update`].
    #[doc(alias = "EVP_DigestFinal_ex")]
    #[doc(alias = "EVP_DigestInit_ex")]
    #[inline]
    #[must_use]
    pub fn finish_reset(&mut self) -> [u8; 32] {
        self.0.finish_reset()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{KEPT, Parts, Sha256, sha1, sha224, sha256, sha384, sha512};
    use crate::md::Algorithm;
    use crate::raw::foreign::ForeignType;

    /// FIPS 180-4's two-block example message (its appendix, "abcdbcde...").
    const TWO_BLOCKS: &[u8] = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";

    /// Verifies: REQ-CRYPTO-269, REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    ///
    /// The one-shot and the streaming digest are one code path over the digest
    /// fetched once (archreview-r50 R50-7, item 3). Inputs: partition (FIPS
    /// 180-4's one-block and two-block examples). Decided by: FIPS 180-4's example
    /// digests (NIST's published examples of SHA-256).
    #[test]
    fn sha256_of_fips_180_s_two_block_example_is_its_digest_at_once_and_in_parts() {
        let expected = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
        assert_eq!(hex::encode(sha256(TWO_BLOCKS)), expected);
        for split in 0..=TWO_BLOCKS.len() {
            let (head, tail) = TWO_BLOCKS.split_at(split);
            let mut parts = Sha256::new();
            parts.update(head);
            parts.update(tail);
            assert_eq!(hex::encode(parts.finish()), expected, "split at {split}");
        }
    }

    /// Verifies: REQ-CRYPTO-269, REQ-CRYPTO-268. Technique: state-transition. Oracle: specification.
    ///
    /// A digest finished and started again on its own context answers each
    /// input's digest as a fresh one would: FIPS 180-4's two examples in
    /// turn, the empty input between them, and each again, every answer
    /// that of the input alone -- nothing of an earlier input carried over.
    #[test]
    fn a_digest_started_again_answers_each_input_as_a_fresh_one() {
        let one_block = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let two_blocks = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let mut kept = Sha256::new();
        for (input, expected) in [
            (&b"abc"[..], one_block),
            (TWO_BLOCKS, two_blocks),
            (b"", empty),
            (b"abc", one_block),
            (TWO_BLOCKS, two_blocks),
        ] {
            kept.update(input);
            assert_eq!(hex::encode(kept.finish_reset()), expected, "{input:?}");
        }
        assert_eq!(hex::encode(kept.finish()), empty);
    }

    /// The context this thread keeps for `algorithm`: where it is, none
    /// where it keeps none; left in its place.
    fn kept_here(algorithm: Algorithm) -> Option<usize> {
        KEPT.with(|kept| {
            let held = kept[algorithm.index()].take();
            let place = held.as_ref().map(|context| context.as_ptr().addr());
            kept[algorithm.index()].set(held);
            place
        })
    }

    /// Verifies: REQ-CRYPTO-269, REQ-CRYPTO-268. Technique: state-transition. Oracle: specification.
    ///
    /// A digest in one call takes the context its thread keeps for the
    /// algorithm and leaves it there started again: FIPS 180-4's examples
    /// in turn on one thread, each answered its own digest, on the one
    /// context made by the thread's first; and what the thread keeps
    /// between two calls is a digest of nothing yet -- ended as it is, it
    /// is the digest of the empty message, nothing of the bytes before it.
    #[test]
    fn a_digest_in_one_call_keeps_its_thread_s_context_started_again() {
        let one_block = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let two_blocks = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        std::thread::spawn(move || {
            assert_eq!(kept_here(Algorithm::Sha256), None, "none before the first");
            assert_eq!(hex::encode(sha256(b"abc")), one_block);
            let context = kept_here(Algorithm::Sha256).expect("kept by the first");
            for (input, expected) in [(TWO_BLOCKS, two_blocks), (b"", empty), (b"abc", one_block)] {
                assert_eq!(hex::encode(sha256(input)), expected, "{input:?}");
                assert_eq!(
                    kept_here(Algorithm::Sha256),
                    Some(context),
                    "the same context"
                );
            }
            let fed = Sha256::fed(|digest| {
                digest.update(b"abcdbcdecdefdefgefghfghighijhijk");
                digest.update(b"ijkljklmklmnlmnomnopnopq");
            });
            assert_eq!(hex::encode(fed), two_blocks);
            assert_eq!(kept_here(Algorithm::Sha256), Some(context));
            let left = KEPT
                .with(|kept| kept[Algorithm::Sha256.index()].take())
                .expect("kept");
            assert_eq!(hex::encode(Parts::<32>(left).finish()), empty);
            // Each algorithm keeps its own.
            assert_eq!(kept_here(Algorithm::Sha512), None);
            assert_eq!(
                hex::encode(sha512(b"abc")),
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                 2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            );
            assert!(kept_here(Algorithm::Sha512).is_some());
        })
        .join()
        .expect("the thread's digests");
    }

    /// Verifies: REQ-CRYPTO-269, REQ-CRYPTO-268. Technique: state-transition. Oracle: specification.
    ///
    /// A digest in one call asked for while another is fed on the same
    /// thread takes a context of its own, the kept one being the other's:
    /// both are answered their own digest, FIPS 180-4's two examples.
    #[test]
    fn a_digest_asked_for_while_one_is_fed_answers_both() {
        let mut inner = [0_u8; 32];
        let outer = Sha256::fed(|digest| {
            digest.update(b"ab");
            inner = sha256(TWO_BLOCKS);
            digest.update(b"c");
        });
        assert_eq!(
            hex::encode(outer),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex::encode(inner),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    /// Verifies: REQ-CRYPTO-269. Technique: exhaustive. Oracle: invariant.
    ///
    /// Every algorithm has a place of its own among the kept contexts, and
    /// within them.
    #[test]
    fn every_algorithm_has_a_place_of_its_own() {
        let all = [
            Algorithm::Md5,
            Algorithm::Sha1,
            Algorithm::Sha224,
            Algorithm::Sha256,
            Algorithm::Sha384,
            Algorithm::Sha512,
            Algorithm::Sha3_256,
            Algorithm::Shake256,
        ];
        let mut places: Vec<usize> = all.iter().map(|algorithm| algorithm.index()).collect();
        places.sort_unstable();
        assert_eq!(places, (0..Algorithm::KINDS).collect::<Vec<_>>());
    }

    /// Verifies: OS-9, REQ-CRYPTO-269. Technique: state-transition. Oracle: specification.
    ///
    /// The kept digest is the one object every thread is answered, the
    /// first use and every later one on four threads at once. That the
    /// object is fetched once, and not fetched again and answered as the
    /// same by OpenSSL's store, `md`'s own test holds.
    #[test]
    fn every_thread_is_answered_the_one_kept_digest() {
        for algorithm in [
            Algorithm::Md5,
            Algorithm::Sha1,
            Algorithm::Sha224,
            Algorithm::Sha256,
            Algorithm::Sha384,
            Algorithm::Sha512,
        ] {
            let first = algorithm.offered().addr();
            let others: Vec<usize> = std::thread::scope(|scope| {
                let threads: Vec<_> = (0..4)
                    .map(|_| scope.spawn(move || algorithm.offered().addr()))
                    .collect();
                threads
                    .into_iter()
                    .map(|t| t.join().expect("a thread"))
                    .collect()
            });
            assert!(others.iter().all(|other| *other == first), "{algorithm:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CRYPTO-269. Technique: property, metamorphic. Oracle: relation.
        ///
        /// The one-shot and the streaming digest agree (archreview-r50 R50-7,
        /// item 3). Inputs: property (any bytes, any split into three).
        /// Decided by: FIPS 180-4's digest is of the message, not of how it was
        /// handed in (metamorphic: the split changes nothing).
        #[test]
        fn any_bytes_in_any_parts_digest_as_at_once(
            data in proptest::collection::vec(any::<u8>(), 0..1024),
            first in any::<usize>(),
            second in any::<usize>(),
        ) {
            let first = first % (data.len() + 1);
            let second = first + second % (data.len() - first + 1);
            let mut parts = Sha256::new();
            parts.update(&data[..first]);
            parts.update(&data[first..second]);
            parts.update(&data[second..]);
            prop_assert_eq!(parts.finish(), sha256(&data));
        }
    }

    // FIPS 180-4's examples: the digests of "abc".

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn sha1_of_abc_is_fips_180_s_digest() {
        assert_eq!(
            hex::encode(sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn sha224_of_abc_is_fips_180_s_digest() {
        assert_eq!(
            hex::encode(sha224(b"abc")),
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
    }

    /// Verifies: REQ-CRYPTO-268, REQ-CRYPTO-269. Technique: partition. Oracle: specification.
    #[test]
    fn sha256_of_abc_is_fips_180_s_digest_at_once_and_in_parts() {
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(hex::encode(sha256(b"abc")), expected);
        let mut parts = Sha256::default();
        parts.update(b"a");
        parts.update(b"bc");
        assert_eq!(hex::encode(parts.finish()), expected);
        assert_eq!(format!("{:?}", Sha256::new()), "Sha256");
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn sha384_of_abc_is_fips_180_s_digest() {
        assert_eq!(
            hex::encode(sha384(b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
             8086072ba1e7cc2358baeca134c825a7"
        );
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn sha512_of_abc_is_fips_180_s_digest() {
        assert_eq!(
            hex::encode(sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    /// Verifies: REQ-CRYPTO-269. Technique: state-transition. Oracle: relation.
    #[test]
    fn a_clone_continues_from_where_it_was_cloned() {
        let mut parts = Sha256::new();
        parts.update(b"a");
        let mut clone = parts.clone();
        clone.update(b"bc");
        assert_eq!(clone.finish(), sha256(b"abc"));
        assert_eq!(parts.finish(), sha256(b"a"));
    }
}
