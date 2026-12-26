// SPDX-License-Identifier: Apache-2.0

//! atomos's own seal under a long-lived key: AES-256-GCM-SIV (RFC 8452,
//! Q-236), a fresh random nonce in front of what is sealed and the tag after
//! it, bound to what it belongs to.
//!
//! Moved here from the vault (decision 0074), byte for byte: what is sealed
//! now is what was sealed.

use atomos_openssl::cipher::Cipher;
use atomos_openssl::cipher_ctx::CipherCtx;
use atomos_secret::{KEY, Key, SecretBox};

use crate::{policy, random};

/// Why a sealing did not open: deliberately nothing more (see [`unseal`]).
#[derive(Debug, thiserror::Error)]
#[error("the sealing did not open")]
pub struct Shut;

/// How long a nonce is, in bytes: the policy's, AES-256-GCM-SIV's 96 bits
/// (RFC 8452).
///
/// Random, with no counter and no state, which a file rewritten by several
/// tools over years should not have to keep: the mode is misuse-resistant, so
/// a nonce that came up twice tells only that one secret was sealed twice
/// under it, never the key -- the property the 192 bits of the cipher before
/// it were chosen for, by another road (Q-236).
pub const NONCE: usize = policy::SEAL.nonce;

/// How long the tag is, in bytes, after the sealed bytes: the policy's.
pub const TAG: usize = policy::SEAL.tag;

// The key every seal takes is the cipher's: a policy that named a cipher of
// another key length would not build.
const _: () = assert!(policy::SEAL.aead.key() == KEY);

// The cipher fetched is the policy's: a policy that named another would not
// build, rather than seal with one it does not name.
const _: () = assert!(matches!(policy::SEAL.aead, policy::Aead::Aes256GcmSiv));

/// Why nothing was sealed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The OpenSSL linked has no AES-256-GCM-SIV.
    #[error("this OpenSSL has no AES-256-GCM-SIV, which 3.2 and later have: {why}")]
    Uncipherable {
        /// What OpenSSL said.
        why: crate::Refused,
    },
    /// No nonce could be made.
    #[error(transparent)]
    Unrandom(#[from] random::Unavailable),
    /// The cipher refused.
    #[error("the secret could not be sealed")]
    Unsealed,
}

/// AES-256-GCM-SIV, OpenSSL's since 3.2: the policy's
/// ([`policy::SEAL`]), as the assertion above holds it.
fn cipher() -> Result<Cipher, Error> {
    Cipher::aes_256_gcm_siv().map_err(|why| Error::Uncipherable { why: why.into() })
}

/// Seal `plain` under `key`, with a fresh nonce in front of it and the tag
/// after it, bound to `about`.
///
/// The one thing this module decides that is not an algorithm: every sealing
/// is bound to something that says *where it belongs* -- an entry to its own
/// name, the master key to the header it sits under. So a line moved between
/// vaults, or a name changed in an editor, fails to open rather than opening
/// as something else.
///
/// # Errors
///
/// [`Error`]: no cipher, no nonce, or a cipher that refused.
pub fn seal(key: &Key, plain: &[u8], about: &[u8]) -> Result<Vec<u8>, Error> {
    sealed_under(key, &random::public_array::<NONCE>()?, plain, about)
}

/// [`seal`] under `nonce`: the one sealing, its nonce given so that a
/// published vector's can be (RFC 8452 appendix C, Wycheproof). Nothing but
/// [`seal`] gives it one outside the tests.
fn sealed_under(
    key: &Key,
    nonce: &[u8; NONCE],
    plain: &[u8],
    about: &[u8],
) -> Result<Vec<u8>, Error> {
    let cipher = cipher()?;
    let sealed = (|| {
        let mut context = CipherCtx::new()?;
        context.encrypt_init(Some(&cipher), Some(key.expose_secret()), Some(nonce))?;
        // What it is bound to first, which no output comes of.
        context.cipher_update(about, None)?;
        let mut out = nonce.to_vec();
        out.reserve(plain.len() + TAG);
        context.cipher_update_vec(plain, &mut out)?;
        context.cipher_final_vec(&mut out)?;
        let mut tag = [0u8; TAG];
        context.tag(&mut tag)?;
        out.extend_from_slice(&tag);
        Ok::<_, atomos_openssl::error::ErrorStack>(out)
    })();
    sealed.map_err(|_| Error::Unsealed)
}

/// Open what [`seal`] sealed. The error says nothing about why.
///
/// Deliberately: a caller turns this into the message that fits -- a wrong
/// passphrase for the master key, an edited file for an entry -- and the
/// difference between "the key is wrong" and "the bytes are wrong" is not
/// something to tell whoever is holding the file.
///
/// # Errors
///
/// [`Shut`], whatever kept it shut.
pub fn unseal(key: &Key, sealed: &[u8], about: &[u8]) -> Result<SecretBox<Vec<u8>>, Shut> {
    let (nonce, rest) = sealed.split_at_checked(NONCE).ok_or(Shut)?;
    let (body, tag) = rest
        .split_at_checked(rest.len().checked_sub(TAG).ok_or(Shut)?)
        .ok_or(Shut)?;
    let cipher = cipher().map_err(|_| Shut)?;
    // Opened into the box it is kept in, room made first: a vector that grew
    // would leave the bytes it held before where nothing wipes them.
    let mut plain = SecretBox::new(Box::new(Vec::with_capacity(body.len() + TAG)));
    let opened = (|| {
        let mut context = CipherCtx::new()?;
        context.decrypt_init(Some(&cipher), Some(key.expose_secret()), Some(nonce))?;
        // The tag before the bytes: the mode's synthetic nonce is checked
        // against it as they are opened.
        context.set_tag(tag)?;
        context.cipher_update(about, None)?;
        let out = plain.expose_secret_mut();
        context.cipher_update_vec(body, out)?;
        context.cipher_final_vec(out)?;
        Ok::<_, atomos_openssl::error::ErrorStack>(())
    })();
    opened.map_err(|_| Shut)?;
    Ok(plain)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_openssl::cipher_ctx::CipherCtx;
    use atomos_secret::{KEY, Key, SecretBox};

    use super::{NONCE, seal, sealed_under, unseal};

    fn key(byte: u8) -> Key {
        SecretBox::new(Box::new([byte; KEY]))
    }

    /// The published vectors (`tests/fixtures/vectors/README.md`).
    fn vectors() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vectors")
    }

    /// The file `name` of the published vectors, read once its digest is
    /// the one `SHA256SUMS` pins.
    fn published(name: &str) -> String {
        let sums = std::fs::read_to_string(vectors().join("SHA256SUMS")).expect("pinned");
        let pinned = sums
            .lines()
            .find_map(|line| line.strip_suffix(name)?.strip_suffix("  "))
            .expect("a digest pinned for the file");
        let bytes = std::fs::read(vectors().join(name)).expect("vendored");
        assert_eq!(hex::encode(crate::digest::sha256(&bytes)), pinned, "{name}");
        String::from_utf8(bytes).expect("text")
    }

    /// One published case of AES-256-GCM-SIV: its bytes, and whether the
    /// sealed bytes are the seal's of the rest.
    #[derive(Debug)]
    struct Case {
        name: String,
        key: Vec<u8>,
        nonce: Vec<u8>,
        about: Vec<u8>,
        plain: Vec<u8>,
        /// What is sealed, then the tag.
        sealed: Vec<u8>,
        valid: bool,
    }

    impl Case {
        /// Holds the seal to the case: a valid case is sealed to its bytes
        /// and opened to its plain text, an invalid one refused.
        fn hold(&self) {
            let key: Key = SecretBox::new(Box::new(
                <[u8; KEY]>::try_from(self.key.as_slice()).expect("a 256-bit key"),
            ));
            let nonce = <[u8; NONCE]>::try_from(self.nonce.as_slice()).expect("a 96-bit nonce");
            let written = [&nonce[..], &self.sealed].concat();
            let opened = unseal(&key, &written, &self.about);
            if self.valid {
                let sealed = sealed_under(&key, &nonce, &self.plain, &self.about).expect("sealed");
                assert_eq!(hex::encode(&sealed), hex::encode(&written), "{}", self.name);
                let opened = opened.expect(&self.name);
                assert_eq!(opened.expose_secret(), &self.plain, "{}", self.name);
            } else {
                assert!(opened.is_err(), "{} opened", self.name);
            }
        }
    }

    /// The cases of RFC 8452's appendices C.2 and C.3 as the RFC writes
    /// them: a field per line, `Name (n bytes) =` or `Name =`, its hex after
    /// the `=` and on the lines below it; every case begins with its
    /// `Plaintext` and ends with its `Result`, the sealed bytes and the tag.
    fn rfc_8452_cases(text: &str) -> Vec<Case> {
        let mut fields: Vec<(String, Option<usize>, String)> = Vec::new();
        for line in text.lines() {
            let continued = line.strip_prefix(&" ".repeat(31));
            if let (Some(hex), Some(last)) = (continued, fields.last_mut()) {
                last.2.push_str(hex.trim());
            } else if let Some((name, value)) = line
                .strip_prefix("   ")
                .filter(|line| !line.starts_with(' '))
                .and_then(|line| line.split_once(" ="))
            {
                let (name, length) = match name.split_once(" (") {
                    Some((name, length)) => {
                        let bytes = length.strip_suffix(" bytes)").expect("a length");
                        (name, Some(bytes.parse().expect("a number")))
                    }
                    None => (name, None),
                };
                fields.push((name.to_owned(), length, value.trim().to_owned()));
            }
        }
        let mut cases = Vec::new();
        let mut case: Vec<&(String, Option<usize>, String)> = Vec::new();
        for field in &fields {
            if field.0 == "Plaintext" {
                case.clear();
            }
            case.push(field);
            if field.0 == "Result" {
                let read = |name: &str| {
                    let (_, length, value) = case
                        .iter()
                        .find(|(named, _, _)| named == name)
                        .unwrap_or_else(|| panic!("{name} in case {}", cases.len() + 1));
                    let bytes = hex::decode(value).expect("hex");
                    if let Some(length) = length {
                        assert_eq!(bytes.len(), *length, "{name}'s length as the RFC says it");
                    }
                    bytes
                };
                cases.push(Case {
                    name: format!("RFC 8452 case {}", cases.len() + 1),
                    key: read("Key"),
                    nonce: read("Nonce"),
                    about: read("AAD"),
                    plain: read("Plaintext"),
                    sealed: read("Result"),
                    valid: true,
                });
            }
        }
        cases
    }

    /// Verifies: the seal is AES-256-GCM-SIV byte for byte, not only an
    /// AEAD of its lengths -- each of RFC 8452's 26 vectors of a 256-bit
    /// key, its counter's wrap among them, sealed to the RFC's result and
    /// opened to its plain text. Technique: specification-based, published
    /// known-answer vectors. Oracle: RFC 8452 appendices C.2 and C.3.
    #[test]
    fn the_seal_answers_rfc_8452_s_vectors() {
        let cases = rfc_8452_cases(&published("rfc8452-appendix-c2-c3.txt"));
        assert_eq!(cases.len(), 26, "C.2's 24 vectors and C.3's 2");
        for case in &cases {
            case.hold();
        }
    }

    /// `case` through the seal's calls but for its associated data, given
    /// in `pieces`, an update each: the sealed bytes and the tag, and what
    /// they open to under the same pieces.
    fn in_pieces(case: &Case, pieces: &[&[u8]]) -> (Vec<u8>, Vec<u8>) {
        let cipher = super::cipher().expect("AES-256-GCM-SIV");
        let mut sealing = CipherCtx::new().expect("a context");
        sealing
            .encrypt_init(Some(&cipher), Some(&case.key), Some(&case.nonce))
            .expect("ready");
        for piece in pieces {
            sealing.cipher_update(piece, None).expect("associated data");
        }
        let mut sealed = vec![];
        sealing
            .cipher_update_vec(&case.plain, &mut sealed)
            .expect("the data");
        sealing.cipher_final_vec(&mut sealed).expect("finished");
        let mut tag = [0_u8; 16];
        sealing.tag(&mut tag).expect("the tag");
        let mut opening = CipherCtx::new().expect("a context");
        opening
            .decrypt_init(Some(&cipher), Some(&case.key), Some(&case.nonce))
            .expect("ready");
        opening.set_tag(&tag).expect("the tag set");
        for piece in pieces {
            opening.cipher_update(piece, None).expect("associated data");
        }
        let mut opened = vec![];
        opening
            .cipher_update_vec(&sealed, &mut opened)
            .expect("the data");
        opening
            .cipher_final_vec(&mut opened)
            .expect("the tag holds");
        sealed.extend_from_slice(&tag);
        (sealed, opened)
    }

    /// Verifies: AES-256-GCM-SIV's associated data is one string however
    /// the binding is handed it -- in pieces, pieces of nothing among them
    /// (CVE-2026-88823: OpenSSL before 3.5.10 took a piece of nothing as a
    /// reset of the pieces before it, so that the tag did not cover them;
    /// the seal hands its associated data over in one update, which the
    /// defect could not reach). Technique: specification-based, each of
    /// RFC 8452's 26 vectors with its associated data cut four ways.
    /// Oracle: RFC 8452 appendices C.2 and C.3.
    #[test]
    fn rfc_8452_s_vectors_answer_with_their_associated_data_in_pieces() {
        let cases = rfc_8452_cases(&published("rfc8452-appendix-c2-c3.txt"));
        let with_associated = cases.iter().filter(|case| !case.about.is_empty()).count();
        assert_eq!(
            (cases.len(), with_associated),
            (26, 16),
            "the RFC's vectors, and those with associated data"
        );
        for case in &cases {
            let about = &case.about[..];
            let (first, second) = about.split_at(about.len() / 2);
            for pieces in [
                vec![&[][..], about],
                vec![about, &[]],
                vec![first, &[], second],
                vec![&[], first, second, &[]],
            ] {
                let (sealed, opened) = in_pieces(case, &pieces);
                assert_eq!(
                    hex::encode(sealed),
                    hex::encode(&case.sealed),
                    "{} in pieces {pieces:?}",
                    case.name
                );
                assert_eq!(opened, case.plain, "{}", case.name);
            }
        }
    }

    /// Verifies: the seal agrees with Project Wycheproof on every case of
    /// a 256-bit key -- the valid ones sealed and opened to their bytes,
    /// each invalid one (a tag changed where an incomplete check passes it)
    /// refused. Among them the empty messages (the vault's seal over
    /// nothing, Q-100; CVE-2026-45446, an empty message's tag, fixed in
    /// OpenSSL 3.5.7): three sealed, and ten with a bit of their tag
    /// flipped, each bound to 16 bytes of associated data, refused.
    /// Technique: specification-based, published vectors with invalid
    /// cases. Oracle: Wycheproof's `aes_gcm_siv_test.json`.
    #[test]
    fn the_seal_answers_wycheproof_s_cases() {
        let file: serde_json::Value =
            serde_json::from_str(&published("wycheproof-aes_gcm_siv_test.json")).expect("JSON");
        let field = |test: &serde_json::Value, name: &str| {
            hex::decode(test[name].as_str().expect("a hex field")).expect("hex")
        };
        let groups = file["testGroups"].as_array().expect("its groups");
        let (mut valid, mut invalid, mut other_keys) = (0, 0, 0);
        let (mut empty_valid, mut empty_invalid) = (0, 0);
        for group in groups {
            let tests = group["tests"].as_array().expect("its cases");
            if group["keySize"].as_u64() != Some(256) {
                other_keys += tests.len();
                continue;
            }
            assert_eq!(group["ivSize"].as_u64(), Some(96));
            assert_eq!(group["tagSize"].as_u64(), Some(128));
            for test in tests {
                let result = test["result"].as_str().expect("a verdict");
                let case = Case {
                    name: format!("Wycheproof case {}", test["tcId"]),
                    key: field(test, "key"),
                    nonce: field(test, "iv"),
                    about: field(test, "aad"),
                    plain: field(test, "msg"),
                    sealed: [field(test, "ct"), field(test, "tag")].concat(),
                    valid: result == "valid",
                };
                let empty = case.plain.is_empty();
                match result {
                    "valid" => {
                        valid += 1;
                        empty_valid += usize::from(empty);
                    }
                    "invalid" => {
                        invalid += 1;
                        empty_invalid += usize::from(empty);
                    }
                    other => panic!(
                        "{}: a verdict the seal has no answer to: {other}",
                        case.name
                    ),
                }
                case.hold();
            }
        }
        assert_eq!((valid, invalid), (69, 34), "the cases of a 256-bit key");
        assert_eq!(
            (empty_valid, empty_invalid),
            (3, 10),
            "the empty messages among them"
        );
        assert_eq!(
            other_keys, 99,
            "the cases of a 128-bit key, no key of the policy's"
        );
        assert_eq!(
            file["numberOfTests"].as_u64(),
            Some(valid + invalid + u64::try_from(other_keys).expect("counted"))
        );
    }

    #[test]
    fn what_was_sealed_comes_back() {
        let sealed = seal(&key(1), b"a secret", b"its name").expect("sealed");
        let plain = unseal(&key(1), &sealed, b"its name").expect("opened");
        assert_eq!(plain.expose_secret().as_slice(), b"a secret");
    }

    #[test]
    fn a_seal_over_nothing_is_held_to_what_it_is_bound_to_and_to_its_tag() {
        // The vault's seal over every line seals nothing, bound to the lines
        // (Q-100): the tag is all there is of it, and has to be checked.
        let sealed = seal(&key(1), &[], b"every line").expect("sealed");
        assert!(unseal(&key(1), &sealed, b"every line").is_ok());
        assert!(unseal(&key(1), &sealed, b"every line but one").is_err());
        assert!(unseal(&key(2), &sealed, b"every line").is_err());
        for at in 0..sealed.len() {
            let mut edited = sealed.clone();
            edited[at] ^= 0x01;
            assert!(
                unseal(&key(1), &edited, b"every line").is_err(),
                "byte {at} changed and it opened"
            );
        }
        let mut zeroed = sealed.clone();
        let tag_at = zeroed.len() - 16;
        zeroed[tag_at..].fill(0);
        assert!(unseal(&key(1), &zeroed, b"every line").is_err());
        // And with nothing after the nonce but a tag of zeros.
        let mut bare = sealed[..12].to_vec();
        bare.extend_from_slice(&[0u8; 16]);
        assert!(unseal(&key(1), &bare, b"every line").is_err());
    }

    #[test]
    fn the_same_secret_twice_is_different_bytes() {
        // A fresh nonce each time, so two vaults holding the same secret do
        // not say so to anybody who can see both.
        let once = seal(&key(1), b"a secret", b"n").expect("sealed");
        let twice = seal(&key(1), b"a secret", b"n").expect("sealed");
        assert_ne!(once, twice);
    }

    #[test]
    fn another_key_does_not_open_it() {
        let sealed = seal(&key(1), b"a secret", b"n").expect("sealed");
        assert!(unseal(&key(2), &sealed, b"n").is_err());
    }

    #[test]
    fn a_name_it_was_not_sealed_against_does_not_open_it() {
        // Which is what stops an entry being renamed, or moved into another
        // vault, by editing a text file.
        let sealed = seal(&key(1), b"a secret", b"its name").expect("sealed");
        assert!(unseal(&key(1), &sealed, b"another name").is_err());
    }

    #[test]
    fn a_byte_changed_anywhere_stops_it_opening() {
        let sealed = seal(&key(1), b"a secret", b"n").expect("sealed");
        for index in 0..sealed.len() {
            let mut edited = sealed.clone();
            edited[index] ^= 1;
            assert!(
                unseal(&key(1), &edited, b"n").is_err(),
                "byte {index} could be changed"
            );
        }
    }

    #[test]
    fn something_too_short_to_hold_a_nonce_is_not_a_secret() {
        // A truncated file is a file, and reading past the end of one is how a
        // parser becomes a vulnerability.
        for length in 0..24 {
            assert!(unseal(&key(1), &vec![0u8; length], b"n").is_err());
        }
    }

    #[test]
    fn a_refusal_says_what_refused() {
        assert_eq!(
            super::Error::Unsealed.to_string(),
            "the secret could not be sealed"
        );
        let said = super::Error::Uncipherable {
            why: atomos_openssl::error::ErrorStack::get().into(),
        }
        .to_string();
        assert!(
            said.starts_with("this OpenSSL has no AES-256-GCM-SIV"),
            "{said}"
        );
        assert_eq!(super::Shut.to_string(), "the sealing did not open");
    }

    /// Verifies: the time of a seal and of its opening, over 4 KiB and over
    /// nothing (the vault's seal over every line, Q-100), said for
    /// measurement 0421. Technique: measurement, seven rounds of 20,000
    /// calls each. Oracle: the median round on the thread's own time (the
    /// clock less its waits for a processor).
    #[test]
    #[ignore = "a measurement: run it with --ignored when the cipher context's updates change, in a release build, as measurement 0421 did"]
    fn a_measurement_of_the_seal_s_time_over_four_kibibytes_and_over_nothing() {
        const ROUNDS: usize = 7;
        const EACH: u32 = 20_000;
        for (what, plain) in [("4 KiB", vec![7_u8; 4096]), ("nothing", Vec::new())] {
            let sealed = seal(&key(1), &plain, b"an entry's name").expect("sealed");
            let median = |work: &dyn Fn()| {
                let mut rounds: Vec<_> = (0..ROUNDS)
                    .map(|_| {
                        let ((), took) = atomos_testkit::own_time::own_time(|| {
                            for _ in 0..EACH {
                                work();
                            }
                        });
                        took / EACH
                    })
                    .collect();
                rounds.sort_unstable();
                rounds[ROUNDS / 2]
            };
            let sealing = median(&|| {
                seal(&key(1), &plain, b"an entry's name").expect("sealed");
            });
            let opening = median(&|| {
                unseal(&key(1), &sealed, b"an entry's name").expect("opened");
            });
            println!("a measurement: over {what}, a seal {sealing:?}, an opening {opening:?}");
        }
    }
}
