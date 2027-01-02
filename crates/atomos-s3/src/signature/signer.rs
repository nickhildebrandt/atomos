// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s-sigv4`: `crates/s3s-sigv4/src/crypto.rs`,
//! `crates/s3s-sigv4/src/methods.rs`; the key derived and used behind a
//! seam of atomos's own, every MAC through `atomos-cryptography`.
//!
//! Where a signature is checked: the one place a secret access key is
//! held, apart from where the request it signs is read (CONTRIBUTING §11d,
//! "What a server reads before it knows who speaks"). The request's reader,
//! [`super::verify`], and an `aws-chunked` body's decoder,
//! [`crate::chunked::Decoder`], work out what was signed -- the canonical
//! request's digest, or a chunk's or a trailer's after the signature
//! before it -- and ask a [`Signer`] whether the signature a client claims
//! is the one its key makes of that ([`Claim`]); the signer answers a
//! [`Verdict`], never a signature and never a key. What it is asked is data
//! anyone may see: a reader that asks it holds nothing a stranger who sends
//! bytes does not, and learns of the key no more than whether a claim
//! holds.
//!
//! [`AccessKeys`] is the one signer that holds keys: a table of secret
//! access keys by their IDs, which derives a scope's key from the secret
//! for each claim, as `SigV4`'s "derive a signing key" says -- the
//! HMAC-SHA-256 chain from `AWS4` and the secret down the day, the region,
//! the service and `aws4_request` -- and builds the string to sign itself
//! from the claim's parts ([`string_to_sign`]). The derived key
//! ([`SigningKey`]) is private to this module: a key is made, held and used
//! here and nowhere else, so that a day's key kept for later claims can be
//! kept only inside [`AccessKeys`]. A process of its own holds it, and the
//! reader asks it over a socket (`atomos-s3-keys`); a test asks it in its
//! own process. The reader cannot tell the two apart: it holds a
//! [`Signer`].
//!
//! s3s-sigv4's HMAC (`crypto.rs`) and its signing parts (`methods.rs`'s
//! `derive_signing_key` and `calculate_signature`): their HMAC is
//! `RustCrypto`'s; here it is OpenSSL's, and the chain's intermediate keys
//! never leave a wiped buffer.

use std::collections::BTreeMap;
use std::fmt;
use std::rc::Rc;

use atomos_cryptography::digest::{self, Sha2};
use atomos_cryptography::mac;
use atomos_secret::SecretString;

use super::credential::read_access_key;
use super::{AmzDate, Credential, SIGNATURE, Scope, Seed, Signature, string_to_sign};
use crate::signature::seam::Unread;

/// `SigV4` fixes HMAC-SHA-256, whose MAC is 32 bytes: the policy's MAC
/// profile, which the signing key is made under, is held to it here, at
/// build time.
const _: () = assert!(mac::LENGTH == SIGNATURE);

/// What `SigV4` puts before the secret access key, the chain's first key.
const PREFIX: &str = "AWS4";

/// How long a digest of what is signed is, in bytes: SHA-256's.
pub const DIGEST: usize = digest::SHA256;

/// What a signature is claimed to be made over, in the parts `SigV4`'s
/// string to sign is built of: the string itself is the signer's to build
/// ([`string_to_sign`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signed {
    /// A request's own string to sign, `AWS4-HMAC-SHA256`: the SHA-256 of
    /// its canonical request.
    Request {
        /// The SHA-256 of the canonical request.
        canonical: [u8; DIGEST],
    },
    /// An `aws-chunked` body's chunk, `AWS4-HMAC-SHA256-PAYLOAD`: the
    /// signature before it -- the request's own for the first -- and the
    /// SHA-256 of the chunk's bytes.
    Chunk {
        /// The signature before it.
        previous: Signature,
        /// The SHA-256 of the chunk's bytes.
        chunk: [u8; DIGEST],
    },
    /// An `aws-chunked` body's trailer, `AWS4-HMAC-SHA256-TRAILER`: the
    /// signature of the completion chunk before it, and the SHA-256 of the
    /// trailer's canonical form.
    Trailer {
        /// The completion chunk's signature.
        previous: Signature,
        /// The SHA-256 of the trailer's canonical form.
        trailer: [u8; DIGEST],
    },
}

impl Signed {
    /// What a request whose canonical request is `canonical_request` signs.
    #[must_use]
    pub fn request(canonical_request: &str) -> Self {
        Self::Request {
            canonical: digest::standard(
                digest::Standard::AwsSignatureV4,
                canonical_request.as_bytes(),
            ),
        }
    }
}

/// A signature a client claims, and what over: whose key -- the
/// credential's access key, for its scope --, at what time, over what, and
/// the signature. Every part is what the request carries in the clear;
/// nothing of it is a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// The credential: the access key and the scope.
    pub credential: Credential,
    /// The request's time.
    pub date: AmzDate,
    /// What is signed.
    pub over: Signed,
    /// The signature claimed.
    pub signature: Signature,
}

/// What a signer answers of a [`Claim`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The signature is the one the key makes of what is signed.
    Holds,
    /// It is not.
    Differs,
    /// No key of the claim's access key is held.
    UnknownAccessKey,
}

/// Why a signer gave no verdict: no answer about the signature at all,
/// which a request is refused for.
#[derive(Debug, thiserror::Error)]
pub enum Unjudged {
    /// OpenSSL would not make or use the key.
    #[error("the signing key could not be made or used")]
    Unkeyed(#[source] mac::Refused),
    /// The key's holder could not be asked, or answered nothing.
    #[error("the key's holder could not be asked")]
    Unasked(#[source] std::io::Error),
    /// The key's holder answered with no record of the seam.
    #[error("the key's holder answered with no record of the seam")]
    Unread(#[source] Unread),
    /// The key's holder refused the claim, saying why.
    #[error("the key's holder refused the claim: {0}")]
    Refused(String),
}

/// Whoever judges a claimed signature: the key's holder, in whatever
/// process it is. A reader of requests holds one and nothing else of a
/// key.
pub trait Signer {
    /// Whether `claim`'s signature is the one the key of its access key
    /// makes of what it is claimed over.
    ///
    /// # Errors
    ///
    /// [`Unjudged`], where no verdict could be had.
    fn matches(&self, claim: &Claim) -> Result<Verdict, Unjudged>;
}

impl<S: Signer + ?Sized> Signer for &S {
    fn matches(&self, claim: &Claim) -> Result<Verdict, Unjudged> {
        (**self).matches(claim)
    }
}

impl<S: Signer + ?Sized> Signer for Rc<S> {
    fn matches(&self, claim: &Claim) -> Result<Verdict, Unjudged> {
        (**self).matches(claim)
    }
}

/// A signed `aws-chunked` body's chain as it is walked: where it starts
/// ([`Seed`]), the signature that held last, and the signer each link is
/// asked of. It holds no key: each link is a [`Claim`] its signer judges.
#[derive(Debug)]
pub struct Chain<S> {
    /// Who judges each link.
    signer: S,
    /// The request's credential.
    credential: Credential,
    /// The request's time.
    date: AmzDate,
    /// The last signature that held: the request's own at the start.
    previous: Signature,
}

impl Seed {
    /// The chain from here, each link judged by `signer`.
    #[must_use]
    pub fn chain<S: Signer>(self, signer: S) -> Chain<S> {
        Chain {
            signer,
            credential: self.credential,
            date: self.date,
            previous: self.signature,
        }
    }
}

/// Where a link of a chain is: a chunk's data, or the trailer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    /// A chunk, by the SHA-256 of its bytes.
    Chunk([u8; DIGEST]),
    /// The trailer, by the SHA-256 of its canonical form.
    Trailer([u8; DIGEST]),
}

impl<S: Signer> Chain<S> {
    /// Whether `signature` is the signature of `link`, made over the one
    /// before it: where it holds, the chain moves on to it.
    ///
    /// # Errors
    ///
    /// [`Unjudged`], where the signer gave no verdict.
    pub fn step(&mut self, link: Link, signature: Signature) -> Result<Verdict, Unjudged> {
        let over = match link {
            Link::Chunk(chunk) => Signed::Chunk {
                previous: self.previous,
                chunk,
            },
            Link::Trailer(trailer) => Signed::Trailer {
                previous: self.previous,
                trailer,
            },
        };
        let verdict = self.signer.matches(&Claim {
            credential: self.credential.clone(),
            date: self.date,
            over,
            signature,
        })?;
        if verdict == Verdict::Holds {
            self.previous = signature;
        }
        Ok(verdict)
    }
}

/// Why a table of access keys was not made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unkept {
    /// An access key's ID given twice.
    #[error("the access key {0} is given twice")]
    Repeated(String),
    /// An ID no credential can name: not 1 to 128 letters, digits, `-` and
    /// `_`. Named by its place among the keys given, counted from one, and
    /// never by its text: an ID and its secret given the wrong way round
    /// would say the secret.
    #[error("the ID of access key {0} of those given is not 1 to 128 letters, digits, '-' and '_'")]
    AccessKey(usize),
}

/// The secret access keys held, by their IDs: the one [`Signer`] that
/// holds keys.
pub struct AccessKeys {
    /// The secrets, by their IDs.
    secrets: BTreeMap<String, SecretString>,
}

impl fmt::Debug for AccessKeys {
    /// The IDs alone.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AccessKeys")
            .field("ids", &self.secrets.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl AccessKeys {
    /// The keys `secrets` names, each an ID and its secret.
    ///
    /// # Errors
    ///
    /// [`Unkept`], for an ID given twice or one no credential can name.
    pub fn new(secrets: impl IntoIterator<Item = (String, SecretString)>) -> Result<Self, Unkept> {
        let mut held = BTreeMap::new();
        for (place, (id, secret)) in (1..).zip(secrets) {
            if read_access_key(&id).is_err() {
                return Err(Unkept::AccessKey(place));
            }
            if held.contains_key(&id) {
                return Err(Unkept::Repeated(id));
            }
            held.insert(id, secret);
        }
        Ok(Self { secrets: held })
    }

    /// The signature the key of `credential`'s access key makes of `over`
    /// at `date`, for the credential's scope: none where no such key is
    /// held. What a client holding the key sends; the reader of requests
    /// asks [`Signer::matches`] alone.
    ///
    /// # Errors
    ///
    /// [`Unjudged::Unkeyed`], where OpenSSL would not make or use the key.
    pub fn sign(
        &self,
        credential: &Credential,
        date: AmzDate,
        over: &Signed,
    ) -> Result<Option<Signature>, Unjudged> {
        let Some(secret) = self.secrets.get(credential.access_key()) else {
            return Ok(None);
        };
        let scope = credential.scope();
        let key = SigningKey::derive(secret, scope).map_err(Unjudged::Unkeyed)?;
        key.sign(string_to_sign(date, scope, over).as_bytes())
            .map(Some)
            .map_err(Unjudged::Unkeyed)
    }
}

impl Signer for AccessKeys {
    /// The signature made anew and compared in constant time
    /// ([`Signature`]'s `==`).
    fn matches(&self, claim: &Claim) -> Result<Verdict, Unjudged> {
        Ok(
            match self.sign(&claim.credential, claim.date, &claim.over)? {
                None => Verdict::UnknownAccessKey,
                Some(made) if made == claim.signature => Verdict::Holds,
                Some(_) => Verdict::Differs,
            },
        )
    }
}

/// The key a scope's signatures are made with: HMAC-SHA-256 of
/// `aws4_request` under the service's key, under the region's, under the
/// day's, under `AWS4` and the secret access key (`SigV4`'s "derive a
/// signing key"). Private to this module: nothing outside it makes, holds
/// or uses one.
struct SigningKey {
    /// The last key of the chain.
    key: mac::Key,
}

impl SigningKey {
    /// The key `secret` signs `scope`'s requests with. The chain's first
    /// key is `AWS4` and the secret access key, of the length `SigV4` and
    /// the key's issuer fix, not atomos's: a key the policy's row of the
    /// MAC names, taken by [`mac::Key::over`] (EX-5).
    fn derive(secret: &SecretString, scope: &Scope) -> Result<Self, mac::Refused> {
        let prefixed = prefixed(secret);
        mac::Key::over(Sha2::Sha256, prefixed.expose_secret())?
            .chained(scope.day().as_bytes())?
            .chained(scope.region().as_bytes())?
            .chained(scope.service().as_bytes())?
            .chained(super::credential::TERMINATOR.as_bytes())
            .map(|key| Self { key })
    }

    /// The signature of `string_to_sign` under this key.
    fn sign(&self, string_to_sign: &[u8]) -> Result<Signature, mac::Refused> {
        self.key.sign(string_to_sign).map(Signature::of_bytes)
    }
}

/// `AWS4` and the secret access key, in a buffer that is wiped.
fn prefixed(secret: &SecretString) -> atomos_secret::Bytes {
    let text = secret.expose_secret().as_bytes();
    let mut whole = vec![0; PREFIX.len() + text.len()].into_boxed_slice();
    whole[..PREFIX.len()].copy_from_slice(PREFIX.as_bytes());
    whole[PREFIX.len()..].copy_from_slice(text);
    atomos_secret::Bytes::new(whole)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use atomos_secret::SecretString;

    use super::{AccessKeys, Chain, Claim, Link, Signed, Signer, Unjudged, Unkept, Verdict};
    use crate::signature::{AmzDate, Credential, Seed, Signature};

    /// An access key ID of no account: what is signed here never names it --
    /// a chunk's and a trailer's strings to sign carry the scope alone, and a
    /// request's claim its canonical digest -- so AWS's examples hold under it.
    const ACCESS_KEY: &str = "AKIDEXAMPLE";

    /// The secret of AWS's examples.
    const SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    /// The examples' one key.
    fn example() -> AccessKeys {
        AccessKeys::new([(ACCESS_KEY.to_owned(), SecretString::new(SECRET.into()))])
            .expect("the examples' key")
    }

    /// The examples' credential, of `access_key`.
    fn credential(access_key: &str) -> Credential {
        Credential::read(&format!("{access_key}/20130524/us-east-1/s3/aws4_request"))
            .expect("a credential")
    }

    /// The examples' time.
    fn date() -> AmzDate {
        AmzDate::read(b"20130524T000000Z").expect("a date")
    }

    /// The signature `text` writes.
    fn signature(text: &str) -> Signature {
        Signature::read(text.as_bytes()).expect("a signature")
    }

    /// What the string to sign of the S3 API reference's "Example: GET
    /// Object" is made over: the SHA-256 its last line writes.
    fn get_object() -> Signed {
        Signed::Request {
            canonical: atomos_hexadecimal::decode(
                b"7344ae5b7ee6c3e7e6b0fe0640412a37625d1fbfff95c48bbb2dc43964946972",
            )
            .expect("a digest"),
        }
    }

    /// The signature AWS documents for "Example: GET Object".
    const GET_OBJECT: &str = "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41";

    #[test]
    fn aws_s_signing_key_example_signs_as_aws_documents() {
        // Oracle: AWS's "Examples of how to derive a signing key for
        // Signature Version 4" -- the signature of the documented string
        // to sign of the GetObject example ("Example: GET Object" of the
        // S3 API reference's header signing page): the whole chain from
        // the secret through the scope, and the string built from the
        // claim's parts.
        let made = example()
            .sign(&credential(ACCESS_KEY), date(), &get_object())
            .expect("signed");
        assert_eq!(made, Some(signature(GET_OBJECT)));
        assert_eq!(
            example()
                .sign(&credential("AKIDOTHER"), date(), &get_object())
                .expect("asked"),
            None
        );
    }

    #[test]
    fn a_claim_holds_where_the_key_makes_its_signature_and_nothing_else() {
        // Partition: the signature the key makes, one bit off it, a key not
        // held; each of the three things signed.
        let keys = example();
        let claim = |access_key: &str, over: Signed, signature: Signature| Claim {
            credential: credential(access_key),
            date: date(),
            over,
            signature,
        };
        let documented = claim(ACCESS_KEY, get_object(), signature(GET_OBJECT));
        assert_eq!(keys.matches(&documented).expect("judged"), Verdict::Holds);
        let mut off = *signature(GET_OBJECT).bytes();
        off[31] ^= 1;
        let differs = claim(ACCESS_KEY, get_object(), Signature::of_bytes(off));
        assert_eq!(keys.matches(&differs).expect("judged"), Verdict::Differs);
        let unknown = claim("AKIDOTHER", get_object(), signature(GET_OBJECT));
        assert_eq!(
            keys.matches(&unknown).expect("judged"),
            Verdict::UnknownAccessKey
        );
        for over in [
            Signed::Chunk {
                previous: signature(GET_OBJECT),
                chunk: [7; 32],
            },
            Signed::Trailer {
                previous: signature(GET_OBJECT),
                trailer: [7; 32],
            },
        ] {
            let made = keys
                .sign(&credential(ACCESS_KEY), date(), &over)
                .expect("signed")
                .expect("held");
            assert_eq!(
                keys.matches(&claim(ACCESS_KEY, over, made))
                    .expect("judged"),
                Verdict::Holds
            );
            assert_eq!(
                keys.matches(&claim(ACCESS_KEY, over, signature(GET_OBJECT)))
                    .expect("judged"),
                Verdict::Differs
            );
        }
    }

    #[test]
    fn a_request_s_string_to_sign_differing_by_one_byte_is_refused_by_the_signer() {
        // The breaker: the canonical request's digest of the documented
        // example, each byte of it changed in turn -- the signer judges the
        // documented signature to differ every time.
        let keys = example();
        let Signed::Request { canonical } = get_object() else {
            panic!("a request's");
        };
        for at in 0..canonical.len() {
            let mut changed = canonical;
            changed[at] ^= 0x01;
            let claim = Claim {
                credential: credential(ACCESS_KEY),
                date: date(),
                over: Signed::Request { canonical: changed },
                signature: signature(GET_OBJECT),
            };
            assert_eq!(
                keys.matches(&claim).expect("judged"),
                Verdict::Differs,
                "byte {at}"
            );
        }
    }

    #[test]
    fn a_table_of_keys_names_each_id_once_and_says_nothing_of_a_secret() {
        // Partition: two keys, one given twice, an ID no credential names.
        let secret = || SecretString::new(SECRET.into());
        let two = AccessKeys::new([
            ("AKIDTWO".to_owned(), secret()),
            (ACCESS_KEY.to_owned(), secret()),
        ])
        .expect("two keys");
        assert_eq!(
            format!("{two:?}"),
            "AccessKeys { ids: [\"AKIDEXAMPLE\", \"AKIDTWO\"] }"
        );
        assert_eq!(
            AccessKeys::new([
                (ACCESS_KEY.to_owned(), secret()),
                (ACCESS_KEY.to_owned(), secret())
            ])
            .map(|_| ()),
            Err(Unkept::Repeated(ACCESS_KEY.to_owned()))
        );
        for id in ["", "AKID/EXAMPLE", &"A".repeat(129)] {
            assert_eq!(
                AccessKeys::new([(ACCESS_KEY.to_owned(), secret()), (id.to_owned(), secret())])
                    .map(|_| ()),
                Err(Unkept::AccessKey(2)),
                "{id}"
            );
        }
        assert_eq!(
            Unkept::Repeated("AKID".to_owned()).to_string(),
            "the access key AKID is given twice"
        );
        // An ID and its secret given the wrong way round: the secret is
        // refused as an ID and not said.
        let swapped = AccessKeys::new([(SECRET.to_owned(), SecretString::new(ACCESS_KEY.into()))])
            .map(|_| ())
            .map_err(|unkept| atomos_error::said(&unkept));
        assert_eq!(
            swapped,
            Err(
                "the ID of access key 1 of those given is not 1 to 128 letters, digits, '-' and '_'"
                    .to_owned()
            )
        );
    }

    /// A signer that answers as `inner` and records each claim it was
    /// asked: the test double of the seam, which holds the key itself.
    #[derive(Debug)]
    struct Recording {
        inner: AccessKeys,
        asked: RefCell<Vec<Claim>>,
    }

    impl Signer for Recording {
        fn matches(&self, claim: &Claim) -> Result<Verdict, Unjudged> {
            self.asked.borrow_mut().push(claim.clone());
            self.inner.matches(claim)
        }
    }

    #[test]
    fn a_chain_moves_on_only_by_a_link_that_held() {
        // State transition: a link that differs leaves the chain where it
        // was, and the next is claimed over the same signature before it;
        // one that holds moves it on. By a borrowed signer and a shared
        // one alike.
        /// The verdicts of a wrong link, the right one and a trailer.
        fn walk<S: Signer>(
            mut chain: Chain<S>,
            wrong: Signature,
            made: Signature,
        ) -> (Verdict, Verdict, Verdict) {
            let mut step = |link, signature| chain.step(link, signature).expect("judged");
            let wrong = step(Link::Chunk([1; 32]), wrong);
            let right = step(Link::Chunk([1; 32]), made);
            let trailer = step(Link::Trailer([2; 32]), made);
            (wrong, right, trailer)
        }
        let recording = Rc::new(Recording {
            inner: example(),
            asked: RefCell::new(Vec::new()),
        });
        let seed = Seed {
            credential: credential(ACCESS_KEY),
            date: date(),
            signature: signature(GET_OBJECT),
        };
        let first = Signed::Chunk {
            previous: seed.signature,
            chunk: [1; 32],
        };
        let made = recording
            .inner
            .sign(&seed.credential, seed.date, &first)
            .expect("signed")
            .expect("held");
        let walked = walk(
            seed.clone().chain(Rc::clone(&recording)),
            seed.signature,
            made,
        );
        assert_eq!(walked, (Verdict::Differs, Verdict::Holds, Verdict::Differs));
        let asked = recording.asked.borrow().clone();
        assert_eq!(asked.len(), 3);
        assert_eq!(asked[0].over, first);
        assert_eq!(asked[1].over, first);
        assert_eq!(
            asked[2].over,
            Signed::Trailer {
                previous: made,
                trailer: [2; 32]
            }
        );
        let wrong = seed.signature;
        assert_eq!(walk(seed.chain(&*recording), wrong, made), walked);
        assert_eq!(recording.asked.borrow().len(), 6);
    }

    #[test]
    fn what_the_reader_hands_the_signer_is_the_request_s_clear_parts_alone() {
        // Class S (decision 0279), by construction: a seed and a claim are
        // made of these fields and no others -- a credential, a time, what
        // is signed and a signature, each sent in the clear -- and what is
        // signed of these parts alone, digests and the signature before
        // it, so that the reader's side of the seam holds no secret and no
        // key. Each pattern below names every field and every form, and
        // fails to compile where one is added; that the crate names a
        // secret nowhere else is read from its sources (tests/seam.rs).
        let seed = Seed {
            credential: credential(ACCESS_KEY),
            date: date(),
            signature: signature(GET_OBJECT),
        };
        let Seed {
            credential,
            date: when,
            signature: claimed,
        } = seed.clone();
        let Claim {
            credential: asked_of,
            date: asked_at,
            over,
            signature: asked_signature,
        } = Claim {
            credential,
            date: when,
            over: get_object(),
            signature: claimed,
        };
        // And each field's type read: what the credential, the time and
        // a signature are is fixed here, so that none becomes a key unseen.
        let _: (&Credential, &AmzDate, &Signature) = (&asked_of, &asked_at, &asked_signature);
        let asked = Claim {
            credential: asked_of.clone(),
            date: asked_at,
            over,
            signature: asked_signature,
        };
        // Nor is the secret in what the claim shows or what the seam sends
        // of it: the reader's side holds the request's parts alone.
        assert!(!format!("{asked:?} {seed:?}").contains(SECRET));
        let sent = asked.encoded();
        assert!(
            !sent
                .windows(SECRET.len())
                .any(|window| window == SECRET.as_bytes())
        );
        assert_eq!(
            (asked_of, asked_at, asked_signature),
            (seed.credential, seed.date, seed.signature)
        );
        for over in [
            over,
            Signed::Chunk {
                previous: claimed,
                chunk: [0; 32],
            },
            Signed::Trailer {
                previous: claimed,
                trailer: [0; 32],
            },
        ] {
            // Each form's fields typed: a signature before it, where there
            // is one, and a digest -- never a key.
            let _: (Option<Signature>, [u8; super::DIGEST]) = match over {
                Signed::Request { canonical } => (None, canonical),
                Signed::Chunk { previous, chunk } => (Some(previous), chunk),
                Signed::Trailer { previous, trailer } => (Some(previous), trailer),
            };
        }
    }

    #[test]
    fn a_signer_s_refusal_says_why() {
        for (unjudged, said) in [
            (
                Unjudged::Unkeyed(
                    atomos_cryptography::mac::Key::over(
                        atomos_cryptography::digest::Sha2::Sha256,
                        &[],
                    )
                    .expect_err("no key of no bytes"),
                ),
                "the signing key could not be made or used",
            ),
            (
                Unjudged::Unasked(std::io::ErrorKind::TimedOut.into()),
                "the key's holder could not be asked",
            ),
            (
                Unjudged::Unread(crate::signature::seam::Unread::Short),
                "the key's holder answered with no record of the seam",
            ),
            (
                Unjudged::Refused("no record".to_owned()),
                "the key's holder refused the claim: no record",
            ),
        ] {
            assert_eq!(unjudged.to_string(), said);
        }
    }
}
