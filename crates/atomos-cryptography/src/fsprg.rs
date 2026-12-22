// SPDX-License-Identifier: Apache-2.0

//! journald's Forward Secure Pseudo-Random Generator: systemd's
//! `src/libsystemd/sd-journal/fsprg.c` (fsprg v0.1, B. Poettering, 2012;
//! LGPL-2.1-or-later), as systemd 257.13 -- the version Debian 13 ships and
//! atomos pins -- has it, ported function by function onto OpenSSL's
//! `BIGNUM` in place of libgcrypt's MPIs.
//!
//! This is no cryptography of atomos's own (CONTRIBUTING §4): it is the
//! published construction journald keys its seals with -- Marson and
//! Poettering, "Practical Secure Logging: Seekable Sequential Key
//! Generators", ESORICS 2013, IACR ePrint 2013/397 -- read the way systemd
//! reads it, so that a seal journald made verifies here, bit for bit. A
//! verification of a journal file needs every epoch's key; this is how one
//! is had (standing exception EX-5: a format whose peer dictates).
//!
//! The construction, in the paper's words and systemd's names:
//!
//! - **The master key** ([`MasterKey::generated`], `FSPRG_GenMK`): two
//!   primes `p` and `q` of `secpar / 2` bits each, both 3 modulo 4, found
//!   from the seed by a deterministic search; their product `n` is the
//!   public key (`mpk`), the primes are the secret one (`msk`).
//! - **The state** ([`State`]): `n`, a square `x` modulo `n` and the epoch.
//!   The first (`FSPRG_GenState0`) squares a number the seed gives; each
//!   next epoch's squares `x` once more
//!   ([`State::evolve`], `FSPRG_Evolve`) -- which nobody without `p` and
//!   `q` can undo, so that a state gives no earlier one. Whoever holds the
//!   primes reaches any epoch at once ([`MasterKey::seek`], `FSPRG_Seek`):
//!   `x` raised to `2^epoch`, by the Chinese remainder theorem.
//! - **The key of an epoch** ([`State::key`], `FSPRG_GetKey`): SHA-256 in
//!   counter mode over the state as it is written down.
//!
//! The verification key `journalctl --setup-keys` prints is the seed: it
//! gives the master key, and so every epoch's state. That is why it is
//! never kept on the machine (decision 0083).
//!
//! **Its secrets are handled as OpenSSL handles an RSA key's.** Every number
//! that is secret -- the primes, their residues and exponents, each state's
//! square -- is held on OpenSSL's secure heap where it has one, wiped when it
//! goes, and flagged `BN_FLG_CONSTTIME`, so that OpenSSL takes its
//! constant-time paths on it: the modular exponentiation in Montgomery form
//! with a fixed window (`BN_mod_exp_mont_consttime`, which libgcrypt's
//! `gcry_mpi_powm` matches since CVE-2017-7526), the inverse without
//! branches, the division of fixed length. What is written down of a secret
//! is written once, into a buffer of its final length, and wiped. What stays
//! variable in time is what `fsprg.c` has variable too: the doubling modulo
//! `p - 1` of `two_to_the`, whose one comparison depends on the prime.
//! The process that holds these is an administrator's, off the machine, for
//! the length of one verification (decision 0095 states the residual
//! risk).

use atomos_openssl::bn::{BigNum, BigNumContext, BigNumRef};
use atomos_openssl::error::ErrorStack;
use atomos_secret::SecretBox;

use crate::digest::Sha256;

/// The security parameter journald uses, the bits of `n`:
/// `FSPRG_RECOMMENDED_SECPAR`.
pub const SECURITY: u16 = 1536;

/// How many bytes of seed journald draws: `FSPRG_RECOMMENDED_SEEDLEN`, 96
/// bits -- the seed of the verification key `journalctl --setup-keys`
/// prints.
pub const SEED: usize = 12;

/// The label `det_randomize` is asked for each value under, after the seed:
/// `RND_GEN_P`, `RND_GEN_Q` and `RND_GEN_X`.
#[derive(Debug, Clone, Copy)]
enum Label {
    /// The prime `p`.
    P = 0x01,
    /// The prime `q`.
    Q = 0x02,
    /// The first state's square.
    X = 0x03,
}

/// Why no master key or state was had.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The security parameter is none `fsprg.c` takes: a multiple of 16
    /// from 16 to 16384 (`ISVALID_SECPAR`).
    #[error("{secpar} is no security parameter of FSPRG's: a multiple of 16 from 16 to 16384")]
    Security {
        /// The parameter.
        secpar: u64,
    },
    /// A public key whose length is not the one its security parameter
    /// says: two bytes of the parameter, then `n` in `secpar / 8` bytes.
    #[error(
        "an FSPRG public key of {length} bytes is none: two bytes of its security parameter, \
         then n in a byte for every eight bits of it"
    )]
    Public {
        /// How long it is.
        length: usize,
    },
    /// OpenSSL refused an operation on its numbers.
    #[error(transparent)]
    Refused(#[from] crate::Refused),
}

impl From<ErrorStack> for Error {
    fn from(stack: ErrorStack) -> Self {
        Self::Refused(stack.into())
    }
}

/// `secpar`, where `fsprg.c` takes it (`ISVALID_SECPAR`).
fn valid(secpar: u64) -> Result<u16, Error> {
    if secpar.is_multiple_of(16) && (16..=16384).contains(&secpar) {
        // At most 16384, so it fits.
        Ok(u16::try_from(secpar).unwrap_or(u16::MAX))
    } else {
        Err(Error::Security { secpar })
    }
}

/// How the security parameter is written ahead of a key or a state:
/// `secpar / 16 - 1`, two bytes, big-endian (`store_secpar`).
#[cfg(test)]
fn stored(secpar: u16) -> [u8; 2] {
    (secpar / 16 - 1).to_be_bytes()
}

/// The security parameter `bytes` write (`read_secpar`).
#[cfg(test)]
fn read_secpar(bytes: [u8; 2]) -> u64 {
    16 * (u64::from(u16::from_be_bytes(bytes)) + 1)
}

/// `x`, unsigned and big-endian, zero-padded on the left to `length` bytes
/// (`mpi_export`), appended to `out`: written straight into a buffer made
/// as long as everything it will hold, which so never moves and leaves no
/// copy behind, the bytes OpenSSL gave wiped as they go.
fn exported(out: &mut Vec<u8>, x: &BigNumRef, length: usize) -> Result<(), ErrorStack> {
    // Every length here is at most 2048 bytes (`secpar` at most 16384).
    let written = SecretBox::new(Box::new(
        x.to_vec_padded(i32::try_from(length).unwrap_or(i32::MAX))?,
    ));
    out.extend_from_slice(written.expose_secret());
    Ok(())
}

/// `bytes`, unsigned and big-endian, as a number held as a secret
/// ([`secret_number`], `mpi_import`).
fn imported(bytes: &[u8]) -> Result<BigNum, ErrorStack> {
    let mut number = secret_number()?;
    number.copy_from_slice(bytes)?;
    Ok(number)
}

/// A number held as a secret, nought until it is written: on OpenSSL's
/// secure heap, wiped when it goes, and every operation on it on OpenSSL's
/// constant-time path (`BN_FLG_CONSTTIME`).
fn secret_number() -> Result<BigNum, ErrorStack> {
    let mut number = BigNum::new_secure()?;
    number.set_const_time();
    Ok(number)
}

/// `length` bytes, deterministically, from `seed` and `index`: SHA-256 of
/// the seed, the index and a counter, each four bytes big-endian, counter
/// after counter (`det_randomize`).
fn randomised(length: usize, seed: &[u8], index: u32) -> atomos_secret::Bytes {
    let mut prefix = Sha256::new();
    prefix.update(seed);
    prefix.update(&index.to_be_bytes());
    let mut out = atomos_secret::Bytes::from(vec![0u8; length].into_boxed_slice());
    for (counter, block) in (0u32..).zip(out.expose_secret_mut().chunks_mut(crate::digest::SHA256))
    {
        let mut hash = prefix.clone();
        hash.update(&counter.to_be_bytes());
        let digest = SecretBox::new(Box::new(hash.finish()));
        block.copy_from_slice(&digest.expose_secret()[..block.len()]);
    }
    out
}

/// The prime of `bits` bits, 3 modulo 4, that `seed` and `label` give: the
/// upper two bits set, so that `n = p q` has the full size, the lower two
/// set, then the next number 4 up until one is prime (`genprime3mod4`).
///
/// systemd asks libgcrypt's `gcry_prime_check`, and this OpenSSL's
/// Miller-Rabin test after trial division, at OpenSSL's rounds for the
/// size: both find the same first prime of the progression, but with a
/// probability below 2^-128 that either takes a composite for one.
fn prime(
    bits: u16,
    seed: &[u8],
    label: Label,
    context: &mut BigNumContext,
) -> Result<BigNum, ErrorStack> {
    let mut bytes = randomised(usize::from(bits / 8), seed, label as u32);
    let buffer = bytes.expose_secret_mut();
    buffer[0] |= 0xc0;
    let last = buffer.len() - 1;
    buffer[last] |= 0x03;
    let mut p = imported(buffer)?;
    while !p.is_prime_fasttest(0, context, true)? {
        p.add_word(4)?;
    }
    Ok(p)
}

/// The square modulo `n` that `seed` gives for a state of `secpar` bits:
/// a number below `n` -- its upper bit cleared, where `n`'s upper two are
/// set -- squared (`gensquare`).
fn square(
    modulus: &BigNumRef,
    seed: &[u8],
    secpar: u16,
    context: &mut BigNumContext,
) -> Result<BigNum, ErrorStack> {
    let mut bytes = randomised(usize::from(secpar / 8), seed, Label::X as u32);
    let buffer = bytes.expose_secret_mut();
    buffer[0] &= 0x7f;
    let x = imported(buffer)?;
    let mut squared = secret_number()?;
    squared.mod_mul(&x, &x, modulus, context)?;
    Ok(squared)
}

/// `2^m` modulo `phi(p) = p - 1`, for a prime `p`, by squaring and
/// multiplying from `m`'s upper bit down (`twopowmodphi`).
fn two_to_the(m: u64, p: &BigNumRef, context: &mut BigNumContext) -> Result<BigNum, ErrorStack> {
    let mut phi = secret_number()?;
    let one = BigNum::from_u32(1)?;
    phi.checked_sub(p, &one)?;
    let bits = m.bit_width();
    let mut r = secret_number()?;
    r.add_word(1)?;
    for bit in (0..bits).rev() {
        let mut squared = secret_number()?;
        squared.mod_mul(&r, &r, &phi, context)?;
        r = squared;
        if m & (1 << bit) != 0 {
            let mut doubled = secret_number()?;
            doubled.checked_add(&r, &r)?;
            if doubled.ucmp(&phi) != std::cmp::Ordering::Less {
                let mut reduced = secret_number()?;
                reduced.checked_sub(&doubled, &phi)?;
                doubled = reduced;
            }
            r = doubled;
        }
    }
    Ok(r)
}

/// `x` split into its residues modulo `p` and modulo `q`
/// (`CRT_decompose`).
fn decomposed(
    x: &BigNumRef,
    (p, q): (&BigNumRef, &BigNumRef),
    context: &mut BigNumContext,
) -> Result<(BigNum, BigNum), ErrorStack> {
    let mut xp = secret_number()?;
    xp.nnmod(x, p, context)?;
    let mut xq = secret_number()?;
    xq.nnmod(x, q, context)?;
    Ok((xp, xq))
}

/// The number modulo `n = p q` whose residues are `xp` and `xq`:
/// `p ((xq - xp) / p mod q) + xp` (`CRT_compose`).
fn composed(
    (xp, xq): (&BigNumRef, &BigNumRef),
    (p, q): (&BigNumRef, &BigNumRef),
    context: &mut BigNumContext,
) -> Result<BigNum, ErrorStack> {
    let mut difference = secret_number()?;
    difference.mod_sub(xq, xp, q, context)?;
    let mut inverse = secret_number()?;
    inverse.mod_inverse(p, q, context)?;
    let mut quotient = secret_number()?;
    quotient.mod_mul(&difference, &inverse, q, context)?;
    let mut product = secret_number()?;
    product.checked_mul(p, &quotient, context)?;
    let mut sum = secret_number()?;
    sum.checked_add(&product, xp)?;
    Ok(sum)
}

/// FSPRG's master key: the two primes the seed gives (`msk`), and their
/// product, the public key (`mpk`). Held as a secret: whoever holds it
/// reaches every epoch's state.
pub struct MasterKey {
    /// The security parameter, the bits of `n`.
    secpar: u16,
    /// The first prime.
    p: BigNum,
    /// The second.
    q: BigNum,
}

impl std::fmt::Debug for MasterKey {
    /// Its security parameter, and nothing of its primes.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MasterKey")
            .field("secpar", &self.secpar)
            .finish_non_exhaustive()
    }
}

impl MasterKey {
    /// The master key `seed` gives at the security parameter `secpar`
    /// (`FSPRG_GenMK`, its seed given): the same primes for the same seed,
    /// every time.
    ///
    /// # Errors
    ///
    /// [`Error::Security`] for a parameter `fsprg.c` does not take, and
    /// [`Error::Refused`] where OpenSSL refused.
    pub fn generated(seed: &atomos_secret::Bytes, secpar: u16) -> Result<Self, Error> {
        let secpar = valid(u64::from(secpar))?;
        let seed = seed.expose_secret();
        let mut context = BigNumContext::new_secure()?;
        let p = prime(secpar / 2, seed, Label::P, &mut context)?;
        let q = prime(secpar / 2, seed, Label::Q, &mut context)?;
        Ok(Self { secpar, p, q })
    }

    /// The public key, as `fsprg.c` writes it: the security parameter, then
    /// `n` in `secpar / 8` bytes -- what the first state is made from, for
    /// the tests that hold the chain to the trapdoor.
    #[cfg(test)]
    fn public(&self) -> Result<Vec<u8>, Error> {
        let mut context = BigNumContext::new()?;
        let mut modulus = BigNum::new()?;
        modulus.checked_mul(&self.p, &self.q, &mut context)?;
        let length = usize::from(self.secpar / 8);
        let mut written = Vec::with_capacity(2 + length);
        written.extend_from_slice(&stored(self.secpar));
        exported(&mut written, &modulus, length)?;
        Ok(written)
    }

    /// The state at `epoch` of the seed `seed`, which gave this key: the
    /// first state's square raised to `2^epoch`, modulo `p` and `q` apart
    /// and composed again (`FSPRG_Seek`).
    ///
    /// # Errors
    ///
    /// [`Error::Refused`], where OpenSSL refused.
    pub fn seek(&self, epoch: u64, seed: &atomos_secret::Bytes) -> Result<State, Error> {
        let seed = seed.expose_secret();
        let mut context = BigNumContext::new_secure()?;
        let mut modulus = BigNum::new()?;
        modulus.checked_mul(&self.p, &self.q, &mut context)?;
        let x = square(&modulus, seed, self.secpar, &mut context)?;
        let primes = (self.p.as_ref(), self.q.as_ref());
        let (xp, xq) = decomposed(&x, primes, &mut context)?;
        let kp = two_to_the(epoch, &self.p, &mut context)?;
        let kq = two_to_the(epoch, &self.q, &mut context)?;
        let mut raised_p = secret_number()?;
        raised_p.mod_exp(&xp, &kp, &self.p, &mut context)?;
        let mut raised_q = secret_number()?;
        raised_q.mod_exp(&xq, &kq, &self.q, &mut context)?;
        let x = composed((&raised_p, &raised_q), primes, &mut context)?;
        Ok(State {
            secpar: self.secpar,
            modulus,
            x,
            epoch,
        })
    }
}

/// A state of the generator: `n`, the square of its epoch and the epoch.
/// Held as a secret: it gives this epoch's key and every later one's.
pub struct State {
    /// The security parameter, the bits of `n`.
    secpar: u16,
    /// The public key: the primes' product.
    modulus: BigNum,
    /// The epoch's square modulo `n`.
    x: BigNum,
    /// The epoch.
    epoch: u64,
}

impl std::fmt::Debug for State {
    /// Its security parameter and epoch, and nothing of its square.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("State")
            .field("secpar", &self.secpar)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

impl State {
    /// The first state, epoch 0, of the public key `public` and the seed
    /// `seed` (`FSPRG_GenState0`): what journald starts from, and the tests
    /// evolve from. A verifier seeks.
    ///
    /// # Errors
    ///
    /// [`Error::Public`] for a key whose length its parameter does not say,
    /// [`Error::Security`] for a parameter `fsprg.c` does not take, and
    /// [`Error::Refused`] where OpenSSL refused.
    #[cfg(test)]
    fn initial(public: &[u8], seed: &atomos_secret::Bytes) -> Result<Self, Error> {
        let length = public.len();
        let Some((head, modulus)) = public.split_first_chunk::<2>() else {
            return Err(Error::Public { length });
        };
        let secpar = valid(read_secpar(*head))?;
        if modulus.len() != usize::from(secpar / 8) {
            return Err(Error::Public { length });
        }
        let modulus = BigNum::from_slice(modulus)?;
        let mut context = BigNumContext::new_secure()?;
        let x = square(&modulus, seed.expose_secret(), secpar, &mut context)?;
        Ok(Self {
            secpar,
            modulus,
            x,
            epoch: 0,
        })
    }

    /// The next epoch's state: `x` squared modulo `n` (`FSPRG_Evolve`).
    ///
    /// # Errors
    ///
    /// [`Error::Refused`], where OpenSSL refused.
    pub fn evolve(&mut self) -> Result<(), Error> {
        let mut context = BigNumContext::new_secure()?;
        let mut squared = secret_number()?;
        squared.mod_mul(&self.x, &self.x, &self.modulus, &mut context)?;
        self.x = squared;
        // `fsprg.c` wraps at 2^64, where no tag's epoch can be: held there.
        self.epoch = self.epoch.saturating_add(1);
        Ok(())
    }

    /// The epoch it is the state of (`FSPRG_GetEpoch`).
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The state as `fsprg.c` writes it: the security parameter, `n` and
    /// `x` in `secpar / 8` bytes each, the epoch in eight bytes big-endian
    /// -- what journald keeps in its sealing key file after its header, and
    /// what the tests hold a state to.
    #[cfg(test)]
    fn written(&self) -> Result<Vec<u8>, Error> {
        let mut written = stored(self.secpar).to_vec();
        written.extend_from_slice(self.unlabelled()?.expose_secret());
        Ok(written)
    }

    /// The state as written, without its security parameter: what a key is
    /// derived from -- in one buffer of its final length.
    fn unlabelled(&self) -> Result<SecretBox<Vec<u8>>, ErrorStack> {
        let length = usize::from(self.secpar / 8);
        let mut written = SecretBox::new(Box::new(Vec::with_capacity(2 * length + 8)));
        exported(written.expose_secret_mut(), &self.modulus, length)?;
        exported(written.expose_secret_mut(), &self.x, length)?;
        written
            .expose_secret_mut()
            .extend_from_slice(&self.epoch.to_be_bytes());
        Ok(written)
    }

    /// The key of `length` bytes this state gives for `index`
    /// (`FSPRG_GetKey`): journald seals each epoch with the 32 bytes of
    /// index 0, as an HMAC-SHA-256 key.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`], where OpenSSL refused.
    pub fn key(&self, length: usize, index: u32) -> Result<atomos_secret::Bytes, Error> {
        Ok(randomised(
            length,
            self.unlabelled()?.expose_secret(),
            index,
        ))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        Error, MasterKey, SECURITY, SEED, State, composed, decomposed, imported, randomised,
        read_secpar, secret_number, stored, two_to_the,
    };

    /// A small security parameter, for properties that need many keys:
    /// the algebra is the same at every size.
    const SMALL: u16 = 128;

    #[test]
    fn a_security_parameter_is_written_and_read_as_fsprg_c_writes_it() {
        for secpar in [16, 128, SECURITY, 16384] {
            assert_eq!(read_secpar(stored(secpar)), u64::from(secpar));
        }
        assert_eq!(stored(SECURITY), [0, 95]);
        for secpar in [0, 8, 24, 16400] {
            let Err(Error::Security { secpar: said }) =
                MasterKey::generated(&atomos_secret::bytes(b"seed"), secpar)
            else {
                panic!("{secpar} was taken");
            };
            assert_eq!(said, u64::from(secpar));
        }
        let said = Error::Security { secpar: 8 }.to_string();
        assert!(said.contains("a multiple of 16"), "{said}");
    }

    #[test]
    fn a_public_key_of_another_length_than_its_parameter_says_is_none() {
        let seed = atomos_secret::bytes(&[7; 12]);
        let public = MasterKey::generated(&seed, SMALL)
            .expect("a key")
            .public()
            .expect("public");
        assert_eq!(public.len(), 2 + usize::from(SMALL / 8));
        for wrong in [&public[..1], &public[..public.len() - 1], &[]] {
            assert!(matches!(
                State::initial(wrong, &seed),
                Err(Error::Public { length }) if length == wrong.len()
            ));
        }
        let mut longer = public.clone();
        longer.push(0);
        let said = State::initial(&longer, &seed)
            .expect_err("too long")
            .to_string();
        assert!(
            said.contains(&format!("of {} bytes", longer.len())),
            "{said}"
        );
        // A parameter that is none, written ahead of a key.
        assert!(matches!(
            State::initial(&[0xff, 0xff, 0], &seed),
            Err(Error::Security { secpar: 1_048_576 })
        ));
        // And OpenSSL's refusal, said as the crate says every one of them.
        let refused = Error::from(atomos_openssl::error::ErrorStack::get());
        assert!(matches!(refused, Error::Refused(_)));
        assert_eq!(
            refused.to_string(),
            crate::Refused::from(atomos_openssl::error::ErrorStack::get()).to_string()
        );
    }

    #[test]
    fn the_counter_mode_hash_is_sha_256_of_seed_index_and_counter() {
        let seed = b"seed";
        let out = randomised(80, seed, 0x0102_0304);
        let block = |counter: u32| {
            let mut input = seed.to_vec();
            input.extend([1, 2, 3, 4]);
            input.extend(counter.to_be_bytes());
            crate::digest::sha256(&input)
        };
        let mut expected = block(0).to_vec();
        expected.extend(block(1));
        expected.extend(&block(2)[..16]);
        assert_eq!(out.expose_secret(), &expected[..]);
        assert_eq!(randomised(0, seed, 0).expose_secret(), b"");
    }

    #[test]
    fn two_to_an_epoch_modulo_phi_is_the_power_counted_out() {
        let mut context = atomos_openssl::bn::BigNumContext::new().expect("a context");
        let p = atomos_openssl::bn::BigNum::from_u32(1_000_003).expect("a prime");
        for m in [0u64, 1, 2, 3, 20, 63, 1_000, u64::MAX] {
            let got = two_to_the(m, &p, &mut context).expect("a power");
            let phi = 1_000_002u128;
            let mut expected = 1u128;
            let mut base = 2u128 % phi;
            let mut exponent = m;
            while exponent > 0 {
                if exponent & 1 == 1 {
                    expected = expected * base % phi;
                }
                base = base * base % phi;
                exponent >>= 1;
            }
            assert_eq!(
                got.to_dec_str().expect("decimal").to_string(),
                expected.to_string(),
                "{m}"
            );
        }
    }

    #[test]
    fn nothing_secret_is_printed() {
        let seed = atomos_secret::bytes(&[9; 12]);
        let master = MasterKey::generated(&seed, SMALL).expect("a key");
        let shown = format!("{master:?}");
        assert_eq!(shown, "MasterKey { secpar: 128, .. }");
        let state = master.seek(3, &seed).expect("a state");
        assert_eq!(format!("{state:?}"), "State { secpar: 128, epoch: 3, .. }");
    }

    #[test]
    fn every_secret_number_takes_openssl_s_constant_time_paths() {
        let seed = atomos_secret::bytes(&[5; 12]);
        let master = MasterKey::generated(&seed, SMALL).expect("a key");
        assert!(master.p.is_const_time() && master.q.is_const_time());
        assert!(secret_number().expect("a number").is_const_time());
        assert!(imported(&[1, 2]).expect("a number").is_const_time());
        let mut context = atomos_openssl::bn::BigNumContext::new().expect("a context");
        let primes = (master.p.as_ref(), master.q.as_ref());
        assert!(
            two_to_the(9, &master.p, &mut context)
                .expect("a power")
                .is_const_time()
        );
        let mut state = master.seek(7, &seed).expect("a state");
        assert!(state.x.is_const_time());
        let (xp, xq) = decomposed(&state.x, primes, &mut context).expect("residues");
        assert!(xp.is_const_time() && xq.is_const_time());
        assert!(
            composed((&xp, &xq), primes, &mut context)
                .expect("composed")
                .is_const_time()
        );
        state.evolve().expect("evolved");
        assert!(state.x.is_const_time());
    }

    #[test]
    fn a_state_is_written_down_once_into_a_buffer_of_its_length() {
        let seed = atomos_secret::bytes(&[3; 12]);
        let state = MasterKey::generated(&seed, SMALL)
            .expect("a key")
            .seek(2, &seed)
            .expect("a state");
        let written = state.unlabelled().expect("written");
        let written = written.expose_secret();
        assert_eq!(written.len(), 2 * usize::from(SMALL / 8) + 8);
        // Never grown, so never moved: no copy of the square left behind
        // in memory given back unwiped.
        assert_eq!(written.capacity(), written.len());
    }

    /// The state journald itself kept, in the sealing key file `fss` a
    /// journald of systemd 257.13 evolved epoch after epoch for the
    /// fixtures (`atomos_testkit::sealed`), and the verification key
    /// `journalctl --setup-keys` printed for it: the state reached by
    /// seeking the file's epoch is the file's, byte for byte, and so is the
    /// one reached by evolving the first state there.
    #[test]
    fn the_state_journald_kept_is_the_one_its_seed_seeks_and_evolves_to() {
        /// How long `FSSHeader` is (`journal-def.h`): where the state
        /// starts.
        const HEADER: usize = 88;
        let fss = atomos_testkit::sealed::SEALING_KEY_FILE;
        let field = |at: usize, length: usize| {
            fss[at..at + length]
                .iter()
                .rev()
                .fold(0, |number, byte| number << 8 | u64::from(*byte))
        };
        assert_eq!(&fss[..8], b"KSHHRHLP", "the sealing key file's signature");
        assert_eq!(field(48, 8), HEADER as u64, "its header's size");
        assert_eq!(field(72, 2), u64::from(SECURITY));
        let kept = &fss[HEADER..];
        assert_eq!(field(80, 8), kept.len() as u64, "the state's size");
        let epoch = u64::from_be_bytes(kept[kept.len() - 8..].try_into().expect("eight bytes"));
        assert!(epoch > 1, "journald evolved it: {epoch}");

        // The seed: the verification key's first part, hyphens left out.
        let digits: String = atomos_testkit::sealed::VERIFICATION_KEY
            .split('/')
            .next()
            .expect("a seed")
            .chars()
            .filter(|character| *character != '-')
            .collect();
        let seed = atomos_secret::bytes(&hex::decode(digits).expect("hexadecimal"));
        assert_eq!(seed.expose_secret().len(), SEED);
        let master = MasterKey::generated(&seed, SECURITY).expect("a master key");
        let sought = master.seek(epoch, &seed).expect("sought");
        assert_eq!(sought.epoch(), epoch);
        assert_eq!(&sought.written().expect("written")[..], kept);

        // The first state, from the public key, evolved epoch by epoch: the
        // same bytes, and the public key journald wrote ahead of each.
        let public = master.public().expect("the public key");
        assert_eq!(public, kept[..2 + usize::from(SECURITY / 8)]);
        let mut evolved = State::initial(&public, &seed).expect("the first state");
        assert_eq!(evolved.epoch(), 0);
        for _ in 0..epoch {
            evolved.evolve().expect("evolved");
        }
        assert_eq!(&evolved.written().expect("written")[..], kept);
        assert_eq!(
            evolved.key(32, 0).expect("a key").expose_secret(),
            sought.key(32, 0).expect("a key").expose_secret()
        );
    }

    proptest! {
        // Each case searches two primes from its seed and squares up to a
        // hundred times: few cases, each slow, and the bound is the epoch.
        #![proptest_config(ProptestConfig::with_cases(24))]

        /// Seeking an epoch is evolving the first state as often: the
        /// trapdoor and the chain agree, and so do their keys.
        #[test]
        fn seeking_an_epoch_is_evolving_to_it(seed in proptest::collection::vec(any::<u8>(), 12), epoch in 0u64..40) {
            let seed = atomos_secret::bytes(&seed);
            let master = MasterKey::generated(&seed, SMALL).expect("a key");
            let public = master.public().expect("public");
            prop_assert_eq!(public[2] & 0x80, 0x80, "n has its full size");
            let mut evolved = State::initial(&public, &seed).expect("the first state");
            for _ in 0..epoch {
                evolved.evolve().expect("evolved");
            }
            let sought = master.seek(epoch, &seed).expect("sought");
            prop_assert_eq!(sought.epoch(), epoch);
            let (one, other) = (
                evolved.written().expect("written"),
                sought.written().expect("written"),
            );
            prop_assert_eq!(&one[..], &other[..]);
            let key = sought.key(32, 0).expect("a key");
            prop_assert_eq!(key.expose_secret().len(), 32);
            let (same, next) = (
                evolved.key(32, 0).expect("a key"),
                sought.key(32, 1).expect("a key"),
            );
            prop_assert_eq!(same.expose_secret(), key.expose_secret());
            prop_assert_ne!(next.expose_secret(), key.expose_secret());
        }
    }
}
