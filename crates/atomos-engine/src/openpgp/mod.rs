// SPDX-License-Identifier: Apache-2.0

//! Checking the signature Debian's archive puts on what it publishes (Q-083),
//! and the detached one a runtime's project puts beside its release (Q-212).
//!
//! The archive says which packages it holds in `InRelease`, a clear-signed
//! message, and a build may take that message's word only once a key the base
//! image already trusts is shown to have said it (§13). This is the check: the
//! OpenPGP framing around a signature -- armour, packets, keys and their
//! bindings, the canonical form of a signed text -- and nothing else of
//! OpenPGP.
//!
//! **No cryptography of our own.** RSA with PKCS #1 v1.5 padding and Ed25519
//! are OpenSSL's (decision 0040); so are SHA-2 and the SHA-1 a version-4
//! fingerprint is, which names a key and protects nothing.
//! What is ours is a few hundred lines of parsing, held to the narrowest form
//! that reads what Debian signs:
//!
//! - **version 4** keys and signatures, the only ones the archive's keyring
//!   holds;
//! - **RSA of 3072 to 8192 bits, and Ed25519** -- the archive's keys are RSA
//!   4096, its release keys Ed25519 (the cryptography standard of
//!   2026-12-13);
//! - **SHA-256, -384 and -512**: a signature over SHA-1 or MD5 counts for
//!   nothing;
//! - a **signing subkey only with its primary's binding and its own signature
//!   back** -- the cross-certification, without which anybody could claim
//!   somebody else's subkey -- and only while neither is revoked or expired;
//! - a key atomos **pins** by the SHA-256 of its key packet, never by its
//!   version-4 fingerprint, which is SHA-1 and names a key without vouching
//!   for it -- and a pinned key's own revocation honoured all the same.
//!
//! Security-relevant parsing has a long history of holes, so this is fuzzed
//! in the `fuzz` stage, and its verdicts are held to `gpgv`'s and `sqv`'s --
//! the verifier apt itself runs -- on Debian's own messages and on broken
//! copies of them, in the `oracle` tests. Neither tool is anywhere near a
//! build path.

mod armour;
mod cleartext;
mod detached;
mod key;
mod packet;
mod signature;

use atomos_cryptography::Refused;
use atomos_gettext::Message;

use key::Key;
use signature::{Hashing, Kind, Signature};

pub use cleartext::{Verified, verify};
pub use detached::{DetachedVerifier, Held, verify_detached};
pub use key::Keyring;

/// The most signatures one message carries: Debian's carry three.
const MOST_SIGNATURES: usize = 16;

/// `now`, as OpenPGP counts time: seconds since 1970, in 32 bits.
fn seconds(now: std::time::SystemTime) -> Result<u32, Error> {
    now.duration_since(std::time::SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|since| u32::try_from(since.as_secs()).ok())
        .ok_or_else(|| Error::bound("a clock outside what OpenPGP can say".to_owned()))
}

/// The signatures in a decoded signature block: one to [`MOST_SIGNATURES`],
/// each a signature packet, those of a version this does not read left out.
///
/// One over a digest OpenPGP does not name refuses the block, as sqv refuses
/// it: no signer makes one, so it is a signature somebody changed -- where a
/// weak digest, SHA-1, is one a signer once made, and counts for nothing.
fn signatures(block: &[u8]) -> Result<Vec<Signature>, Error> {
    let signatures: Vec<Signature> = packet::packets(block)?
        .into_iter()
        .map(|packet| {
            if packet.tag != 2 {
                return Err(Error::packet(format!(
                    "a packet of type {} where only signatures go",
                    packet.tag
                )));
            }
            Signature::read(packet.body)
        })
        .filter(|read| !matches!(read, Err(Error::Unsupported(_))))
        .collect::<Result<_, _>>()?;
    if signatures.iter().any(|signature| !signature.digest_named()) {
        return Err(Error::packet(
            "a signature over a digest OpenPGP does not name".to_owned(),
        ));
    }
    if signatures.is_empty() || signatures.len() > MOST_SIGNATURES {
        return Err(Error::bound(format!(
            "{} signatures, where one to {MOST_SIGNATURES} are read",
            signatures.len()
        )));
    }
    Ok(signatures)
}

/// The check of a message's signatures against a keyring, fed what they
/// are over as it comes: the clear-signed message's rule and the detached
/// signature's, one path for a canonical text, a file in memory and one
/// decompressed as it is read.
///
/// A signature by a key the keyring does not hold, or no longer trusts --
/// expired, revoked -- counts for nothing either way, which is how one key
/// hands over to the next. A signature that names a key the keyring trusts
/// and does **not** verify refuses the whole message: that is what a
/// forgery looks like. What can be said of a signature without the data is
/// said before a byte of it is read ([`Judging::new`]), for every signature
/// in order -- so a signature of another kind, or one by a trusted key
/// with a critical field this does not understand, refuses the message
/// before any other's value is checked; only the signatures that can still
/// hold are fed the data, each its own digest, and none holds a copy of it
/// ([`signature::Hashing`]); their values are checked in order at the end
/// ([`Judging::verdict`]).
#[derive(Debug)]
struct Judging<'k> {
    /// The signatures that can still hold, each with the key it names, when
    /// that key stops signing as the keyring says it today, and its digest
    /// being fed.
    checks: Vec<Check<'k>>,
    /// Why each of the others counts for nothing.
    why: Vec<String>,
}

/// One signature that can still hold, while the data is fed.
#[derive(Debug)]
struct Check<'k> {
    /// The signature.
    signature: Signature,
    /// The key it names, trusted to have made it.
    key: &'k Key,
    /// When that key stops signing, as the keyring says it today: a renewed
    /// certificate carried since a release was signed moves its end.
    ends: Option<u32>,
    /// Its digest, being fed.
    hashing: Hashing,
}

impl<'k> Judging<'k> {
    /// The check of `signatures` of `kind` -- on `what`, for the message
    /// that says otherwise -- against the keys of `keyring` that may sign
    /// at `now`, or at the moment each signature says it was made where the
    /// keyring judges so ([`Keyring::when_signed`]).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] where a signature is of another kind than what
    /// it is on; [`Error::Forged`] for one by a trusted key that cannot be
    /// good, with a critical field this does not understand (RFC 9580,
    /// 5.2.3.7); [`Error::Uncomputed`] where OpenSSL would not set up a
    /// digest.
    fn new(
        keyring: &'k Keyring,
        signatures: Vec<Signature>,
        (kind, what): (Kind, &str),
        now: u32,
    ) -> Result<Self, Error> {
        let mut checks = Vec::new();
        let mut why = Vec::new();
        // The keys that may sign now, with when each stops as the keyring
        // says it today.
        let current = keyring.signers(now, now);
        for signature in signatures {
            if signature.kind != kind {
                return Err(Error::signature_type(format!(
                    "a signature on {what} that is not over what it is"
                )));
            }
            // The keys that may have made it, their lives judged where the
            // keyring judges them: at the check's moment, or at the
            // signature's own (`Keyring::when_signed`).
            let at = keyring.lives_at(signature.created, now);
            let then;
            let trusted = if at == now {
                &current
            } else {
                then = keyring.signers(at, now);
                &then
            };
            let Some(maker) = trusted
                .iter()
                .find(|candidate| candidate.key.named_by(&signature))
            else {
                why.push(format!(
                    "{}: not a key the image trusts to sign {}",
                    issuer(&signature),
                    keyring.judged_when()
                ));
                continue;
            };
            if signature.hash().is_none() {
                why.push(format!(
                    "{}: a digest too weak to count",
                    issuer(&signature)
                ));
                continue;
            }
            let key = maker.key;
            if !signature.holds_at(now) || signature.created < key.created {
                why.push(format!(
                    "{}: made at a time it cannot hold",
                    issuer(&signature)
                ));
                continue;
            }
            let Some(over) = signature.over() else {
                return Err(Error::Forged(issuer(&signature)));
            };
            let ends = current
                .iter()
                .find(|today| today.key.fingerprint == key.fingerprint)
                .map_or(maker.ends, |today| today.ends);
            checks.push(Check {
                signature,
                key,
                ends,
                hashing: over.hashing()?,
            });
        }
        Ok(Self { checks, why })
    }

    /// `data` fed to every signature that can still hold, after what was
    /// before.
    ///
    /// # Errors
    ///
    /// [`Error::Uncomputed`] where OpenSSL refused the bytes.
    fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        for check in &mut self.checks {
            check.hashing.update(data)?;
        }
        Ok(())
    }

    /// Who signed all that was fed, and when: the fingerprints of the keys
    /// whose signatures hold, the moment each says it was made, and when
    /// each key stops signing.
    ///
    /// # Errors
    ///
    /// [`Error::Forged`] for a bad signature by a trusted key;
    /// [`Error::Unsigned`] when no signature holds, with each and why;
    /// [`Error::Uncomputed`] where OpenSSL would not finish a digest.
    fn verdict(self) -> Result<detached::Held, Error> {
        let mut good = Vec::new();
        let mut moments = Vec::new();
        let mut ends = Vec::new();
        for check in self.checks {
            if !check.signature.made(&check.key.public, check.hashing)? {
                return Err(Error::Forged(issuer(&check.signature)));
            }
            good.push(atomos_hexadecimal::encode_upper(check.key.fingerprint));
            moments.push(u64::from(check.signature.created));
            ends.push(check.ends.map(u64::from));
        }
        if good.is_empty() {
            return Err(Error::Unsigned(self.why.join("; ")));
        }
        Ok(detached::Held {
            signers: good,
            moments,
            ends,
        })
    }
}

/// Who a signature says made it, in hex.
fn issuer(signature: &Signature) -> String {
    match (signature.issuer_fingerprint, signature.issuer_id) {
        (Some(fingerprint), _) => atomos_hexadecimal::encode_upper(fingerprint),
        (None, Some(id)) => atomos_hexadecimal::encode_upper(id),
        (None, None) => "a signature that does not say who made it".to_owned(),
    }
}

/// The largest key file this reads: Debian's keyring is fifty-six kilobytes.
const LARGEST_KEYRING: usize = 4 << 20;

/// The largest signed message this reads: an `InRelease` is a few hundred
/// kilobytes.
const LARGEST_MESSAGE: usize = 16 << 20;

/// How far apart two clocks may be: a signature made a few minutes from now
/// by the archive's clock is one made now. Thirty minutes, as Sequoia allows.
pub(crate) const SKEW: u32 = 30 * 60;

atomos_error::error! {
    /// Why a message or a key file was not taken.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It is not what it says it is, and where.
        #[error("not a well-formed OpenPGP file: {0}")]
        Malformed(Malformed),

        /// A version or an algorithm this does not read -- inside a key file, a
        /// key that is left out rather than a reason to refuse the file.
        #[error("{0}, which this does not read")]
        Unsupported(String),

        /// A signature that names a key the image trusts, and was not made by it.
        #[error("a signature that names the trusted key {0} and was not made by it")]
        Forged(String),

        /// No signature on it was made by a key the image trusts to sign now.
        #[error("no signature on it holds: {0}")]
        Unsigned(String),

        /// OpenSSL would not compute the digest a signature is over: nothing
        /// was judged.
        #[error("the digest a signature is over was not computed: {0}")]
        Uncomputed(String),

        /// A key file that is to hold the pinned certificates alone, and holds
        /// another, fewer, or one of a kind this does not read
        /// ([`Keyring::pinned`]).
        #[error(
            "the key file is to hold {} alone, and holds {}",
            held(pins, 0),
            held(found, *unread)
        )]
        Unpinned {
            /// The pins of the certificates it is to hold.
            pins: Vec<String>,
            /// The pin of each certificate it holds that this reads.
            found: Vec<String>,
            /// How many it holds of a kind this does not read.
            unread: usize,
        },
    }
}

/// A count of the certificates of a kind this does not read.
const UNREAD: Message = Message::counted(
    "%s certificate of a kind this does not read",
    "%s certificates of a kind this does not read",
);

impl From<Refused> for Error {
    /// OpenSSL's refusal to compute a signature's digest, said as that:
    /// the one refusal of atomos-cryptography's this module passes on -- a
    /// key it cannot make is a key that made nothing, and an RSA check
    /// OpenSSL refuses is one that does not hold.
    fn from(refused: Refused) -> Self {
        Self::Uncomputed(atomos_error::said(&refused))
    }
}

/// What a key file holds, said: each pin, and the certificates unread.
fn held(found: &[String], unread: usize) -> String {
    let mut said: Vec<String> = found.iter().map(|pin| format!("the pin {pin}")).collect();
    if unread > 0 {
        said.push(UNREAD.english_counted(unread as u64));
    }
    if said.is_empty() {
        "no certificate".to_owned()
    } else {
        said.join(", ")
    }
}

impl Error {
    fn armour(why: impl Into<String>) -> Self {
        Self::Malformed(Malformed::Armour(why.into()))
    }

    fn header(why: impl Into<String>) -> Self {
        Self::Malformed(Malformed::Header(why.into()))
    }

    fn packet(why: impl Into<String>) -> Self {
        Self::Malformed(Malformed::Packet(why.into()))
    }

    /// A refusal of a packet's form, made one of its framing: the reads
    /// that say where a packet ends.
    fn framing_of(self) -> Self {
        let Self::Malformed(cause) = self else {
            return self;
        };
        Self::Malformed(Malformed::Framing(cause.to_string()))
    }

    fn signature_type(why: impl Into<String>) -> Self {
        Self::Malformed(Malformed::SignatureType(why.into()))
    }

    fn bound(why: impl Into<String>) -> Self {
        Self::Malformed(Malformed::Bound(why.into()))
    }
}

atomos_error::error! {
    /// Where a file departs from the form RFC 9580 gives it. The layer tells
    /// the strictnesses this verifier declares beyond `sqv` and `gpgv` -- a
    /// form they read and this refuses -- from the rest, and the `oracle` tests
    /// accept a refusal `sqv` does not share only for a declared one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// The text around the packets (RFC 9580, 6 and 7): the clear-signed
        /// frame and where its parts start and end, dash-escaping, text that is
        /// not UTF-8, the armour, its base64 alphabet and padding. A declared
        /// strictness: armour that only nearly says where a part starts or
        /// ends, or base64 not in its one form, is refused here and read by
        /// both tools.
        #[error("{0}")]
        Armour(String),

        /// A header on a clear-signed message other than a `Hash:` header that
        /// lists the registry's names (RFC 9580, 6.2.2.3 and 7.1). Refused as
        /// the RFC has a reader decline it; declared, as a tool may read such a
        /// message all the same.
        #[error("{0}")]
        Header(String),

        /// The packets the armour holds: their lengths, a key, a signature and
        /// its fields (RFC 9580, 4 and 5), inside a packet framed whole. Held
        /// to `gpgv`'s verdict: a signature beside a good one that this cannot
        /// read refuses the file here and for `gpgv`, where `sqv` lets the good
        /// one carry it -- the `oracle` tests accept nothing more lenient.
        #[error("{0}")]
        Packet(String),

        /// Where a packet ends (RFC 9580, 4.2): a first octet that is no
        /// packet's, the old format's indeterminate length, a packet in parts, a
        /// length past the file. A declared strictness: `sqv` reads the
        /// signatures before a packet it cannot frame and lets a good one among
        /// them carry the file, and this refuses the file.
        #[error("{0}")]
        Framing(String),

        /// A signature of a type other than the one for what it is on: a
        /// binary document's on a clear-signed text, a text document's on a
        /// file (RFC 9580, 5.2.1). A declared strictness: `sqv` checks either
        /// over either, and this refuses the one that is not over what it is.
        #[error("{0}")]
        SignatureType(String),

        /// Past a bound this reads to: a file's size, the number of signatures
        /// on it, a clock OpenPGP cannot say.
        #[error("{0}")]
        Bound(String),
    }
}

#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
mod tests {
    use super::signature::tests::{MADE, signature};
    use super::{Error, Judging, Keyring, Kind, Malformed, Signature, seconds, signatures};

    /// A packet of `tag`, in the new format, `body` short enough for one
    /// octet of length.
    fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0xc0 | tag, u8::try_from(body.len()).expect("short")];
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn a_signature_block_holds_one_to_sixteen_signatures_and_nothing_else() {
        let one = packet(2, &signature(0x01, &MADE));
        assert_eq!(signatures(&one).expect("one").len(), 1);
        assert_eq!(
            signatures(&one.repeat(16)).expect("sixteen").len(),
            16,
            "Debian's carry three"
        );
        assert_eq!(
            signatures(&one.repeat(17)),
            Err(Error::bound("17 signatures, where one to 16 are read"))
        );
        assert_eq!(
            signatures(&[]),
            Err(Error::bound("0 signatures, where one to 16 are read"))
        );
        // A version this does not read is left out -- and alone, is none.
        let mut v3 = signature(0x01, &MADE);
        v3[0] = 3;
        assert_eq!(
            signatures(&[packet(2, &v3), one.clone()].concat())
                .expect("the one read")
                .len(),
            1
        );
        assert_eq!(
            signatures(&packet(2, &v3)),
            Err(Error::bound("0 signatures, where one to 16 are read"))
        );
        // A key packet where only signatures go.
        assert_eq!(
            signatures(&[one.clone(), packet(6, &[4])].concat()),
            Err(Error::packet("a packet of type 6 where only signatures go"))
        );
        // A digest nobody names: a signature somebody changed.
        let mut unnamed = signature(0x01, &MADE);
        unnamed[3] = 136;
        assert_eq!(
            signatures(&[one, packet(2, &unnamed)].concat()),
            Err(Error::packet(
                "a signature over a digest OpenPGP does not name"
            ))
        );
    }

    /// Requirement: a digest OpenSSL would not compute judges nothing: it is
    /// said as that, never as a forgery or a signature that holds.
    /// Technique: a refusal of OpenSSL's, converted. Oracle: the error's
    /// own words.
    #[test]
    fn a_refusal_of_openssl_s_is_said_as_a_digest_not_computed() {
        let refused =
            atomos_cryptography::key::PrivateKey::read_pem(b"no key").expect_err("no key");
        let said = atomos_error::said(&refused);
        let error = Error::from(refused);
        assert_eq!(error, Error::Uncomputed(said.clone()));
        assert_eq!(
            error.to_string(),
            format!("the digest a signature is over was not computed: {said}")
        );
    }

    #[test]
    fn only_a_malformed_file_s_refusal_becomes_one_of_framing() {
        assert_eq!(
            Error::packet("a length past the file").framing_of(),
            Error::Malformed(Malformed::Framing("a length past the file".to_owned()))
        );
        let forged = Error::Forged("a key".to_owned());
        assert_eq!(forged.clone().framing_of(), forged);
    }

    #[test]
    fn a_signature_of_the_other_type_is_refused_as_not_over_what_it_is() {
        let judge = |kind: u8, of: (Kind, &str)| {
            let signature = Signature::read(&signature(kind, &MADE)).expect("a signature");
            Judging::new(&Keyring::default(), vec![signature], of, 10).and_then(Judging::verdict)
        };
        assert_eq!(
            judge(0x00, (Kind::Text, "a clear-signed message")),
            Err(Error::Malformed(Malformed::SignatureType(
                "a signature on a clear-signed message that is not over what it is".to_owned()
            )))
        );
        assert_eq!(
            judge(0x01, (Kind::Binary, "a file")),
            Err(Error::Malformed(Malformed::SignatureType(
                "a signature on a file that is not over what it is".to_owned()
            )))
        );
    }

    #[test]
    fn a_signature_is_said_by_whom_it_says_made_it_or_as_saying_nothing() {
        let said = |hashed: &[u8]| {
            let signature = Signature::read(&signature(0x01, hashed)).expect("a signature");
            Judging::new(
                &Keyring::default(),
                vec![signature],
                (Kind::Text, "a clear-signed message"),
                10,
            )
            .and_then(Judging::verdict)
        };
        assert_eq!(
            said(&MADE),
            Err(Error::Unsigned(
                "a signature that does not say who made it: not a key the image trusts to sign now"
                    .to_owned()
            ))
        );
        // By its key ID alone, as older signers say it.
        let mut by_id = MADE.to_vec();
        by_id.extend_from_slice(&[9, 16, 0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 1]);
        assert_eq!(
            said(&by_id),
            Err(Error::Unsigned(
                "DEADBEEF00000001: not a key the image trusts to sign now".to_owned()
            ))
        );
    }

    #[test]
    fn a_clock_is_what_32_bits_of_seconds_since_1970_hold() {
        let at = |seconds: u64| std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds);
        assert_eq!(seconds(at(0)), Ok(0));
        assert_eq!(seconds(at(u64::from(u32::MAX))), Ok(u32::MAX));
        let outside = Err(Error::bound(
            "a clock outside what OpenPGP can say".to_owned(),
        ));
        assert_eq!(seconds(at(1 << 32)), outside);
        assert_eq!(
            seconds(std::time::UNIX_EPOCH - std::time::Duration::from_secs(1)),
            outside
        );
    }
}
