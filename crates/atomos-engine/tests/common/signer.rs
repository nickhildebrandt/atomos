// SPDX-License-Identifier: Apache-2.0

//! An OpenPGP signer of the tests' own: a key made at the run, as a lone
//! version-4 key packet a keyring pins, and a binary detached signature by
//! it made as RFC 9580 says a signer makes one -- for data no fixture can
//! hold (a release of hundreds of megabytes, fed as it is made) and for
//! signatures no signer that respects the standard makes (a critical field
//! nobody understands).

#![expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]

use atomos_cryptography::digest::{Digesting, Sha2};
use atomos_cryptography::key::{Kind, PrivateKey};
use atomos_cryptography::policy::keys::KeyKind;

/// When the key was made, and its signature a second later.
pub(crate) const KEY_MADE: u32 = 1_600_000_000;

/// A multiprecision integer (RFC 9580, 3.2): its length in bits, then its
/// bytes without leading zeros.
fn mpi(bytes: &[u8]) -> Vec<u8> {
    let start = bytes
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(bytes.len());
    let bytes = &bytes[start..];
    let bits = bytes
        .first()
        .map_or(0, |top| 8 * bytes.len() - top.leading_zeros() as usize);
    let mut out = u16::try_from(bits).expect("short").to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

/// A packet of the current framing (RFC 9580, 4.2.1) with a body shorter
/// than 192 bytes.
fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xc0 | tag, u8::try_from(body.len()).expect("short")];
    out.extend_from_slice(body);
    out
}

/// An Ed25519 key made here, as a lone version-4 public key packet (RFC
/// 9580, 5.5.2), and its binary detached signature over SHA-512 of what
/// `feed` feeds the digest, as a signer makes one: the data, the
/// signature's hashed part -- its creation time, its issuer's fingerprint,
/// then `fields` -- and its trailer hashed (5.2.4), the digest signed
/// (`EdDSALegacy`, 5.2.3.3).
pub(crate) fn signed(fields: &[u8], feed: impl FnOnce(&mut Digesting<Sha2>)) -> (Vec<u8>, Vec<u8>) {
    let private = PrivateKey::made(KeyKind::probe(Kind::Ed25519)).expect("a key");
    let point = private
        .public()
        .and_then(|key| key.raw())
        .expect("its point");
    let mut body = vec![4];
    body.extend_from_slice(&KEY_MADE.to_be_bytes());
    // Ed25519's curve, then the point, prefixed 0x40, as 263 bits.
    body.extend_from_slice(&[22, 9, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01]);
    body.extend_from_slice(&[0x01, 0x07, 0x40]);
    body.extend_from_slice(&point);
    let mut framed = vec![0x99];
    framed.extend_from_slice(&u16::try_from(body.len()).expect("short").to_be_bytes());
    framed.extend_from_slice(&body);
    let fingerprint = atomos_cryptography::digest::sha1_fingerprint(&framed);
    // Binary, Ed25519, SHA-512; made a second after the key, by it.
    let mut hashed = vec![5, 2];
    hashed.extend_from_slice(&(KEY_MADE + 1).to_be_bytes());
    hashed.extend_from_slice(&[22, 33, 4]);
    hashed.extend_from_slice(&fingerprint);
    hashed.extend_from_slice(fields);
    let mut signature = vec![4, 0x00, 22, 10];
    signature.extend_from_slice(&u16::try_from(hashed.len()).expect("short").to_be_bytes());
    signature.extend_from_slice(&hashed);
    let mut trailer = vec![0x04, 0xff];
    trailer.extend_from_slice(&u32::try_from(signature.len()).expect("short").to_be_bytes());
    let mut digest = Digesting::new(Sha2::Sha512).expect("a digest");
    feed(&mut digest);
    digest.update(&signature).expect("fed");
    digest.update(&trailer).expect("fed");
    let digest = digest.finish().expect("finished");
    let digest = digest.as_bytes();
    let value = private.sign(digest).expect("signed");
    signature.extend_from_slice(&[0, 0]);
    signature.extend_from_slice(&digest[..2]);
    signature.extend(mpi(&value[..32]));
    signature.extend(mpi(&value[32..]));
    (packet(6, &body), packet(2, &signature))
}
