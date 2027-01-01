// SPDX-License-Identifier: Apache-2.0

//! TSIG (RFC 8945): an update signed with the key the server shares, and its
//! answer believed only where it is signed with the same key over the request
//! it answers.
//!
//! HMAC-SHA256 alone: the algorithm RFC 8945 §6 says implementations must
//! support and the one `tsig-keygen` makes by default -- the policy's MAC
//! (decision 0074).

use atomos_cryptography::digest::Sha2;
use atomos_cryptography::mac;
use atomos_dns::name::Name;
use atomos_dns::tsig::{self as framing, BADKEY, BADSIG, BADTIME, Signature, hmac_sha256};

/// How far apart the two clocks may be, in seconds: what RFC 8945 §5.2.3
/// recommends.
pub const FUDGE: u16 = 300;

/// A key the server shares: its name, as the server's configuration has it,
/// and the secret.
pub struct Key {
    name: Name,
    secret: mac::Key,
}

impl std::fmt::Debug for Key {
    /// By its name: the secret is the secret.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Key")
            .field("name", &self.name.to_string())
            .finish_non_exhaustive()
    }
}

atomos_error::error! {
    /// A key that could not be held.
    #[derive(Debug)]
    pub enum Unkeyed {
        /// Its name is none a message carries.
        #[error("the key's name is no DNS name")]
        Name(#[from] atomos_dns::Error),
        /// Its name is the root, which names no key.
        #[error("the key's name is the root")]
        Root,
        /// Its secret is shorter than the MAC's floor
        /// ([`mac::FLOOR`]): said by its length, never its value.
        #[error(
            "the TSIG secret is {length} bytes; at least {least} are needed (REQ-CRYPTO-166): ask \
             the DNS provider for a secret of at least {least} bytes -- `tsig-keygen -a hmac-sha256` \
             makes one that long -- put its base64 into the project's vault with `atomos vault set \
             <entry>`, the entry dyndns.key names, and build the machine again",
            least = mac::FLOOR
        )]
        Short {
            /// How many bytes it is.
            length: usize,
        },
        /// Its secret could not be held as a key.
        #[error("the key: {why}")]
        Secret {
            /// Why.
            why: mac::Refused,
        },
    }
}

impl Key {
    /// The key `name`, from the secret's bytes, decoded: the provider's,
    /// of the length it gave them, which is not atomos's to fix -- a key
    /// whose length a protocol's peer fixes (EX-5), taken by
    /// [`mac::Key::over`] and named in the policy's row of the MAC -- but
    /// held to the MAC's floor ([`mac::FLOOR`]) here, where the program
    /// reads it, before anything is keyed (REQ-CRYPTO-166), as the build
    /// and `atomos test` hold it where they read the vault.
    ///
    /// # Errors
    ///
    /// [`Unkeyed`], with why, where the name is none or the root, the
    /// secret is shorter than the floor, or it could not be held as a key.
    pub fn new(name: &str, secret: &atomos_secret::Bytes) -> Result<Self, Unkeyed> {
        let name = name.parse::<Name>()?;
        if name.is_root() {
            return Err(Unkeyed::Root);
        }
        let length = secret.expose_secret().len();
        if length < mac::FLOOR {
            return Err(Unkeyed::Short { length });
        }
        Ok(Self {
            name: name.lowercased(),
            secret: mac::Key::over(Sha2::Sha256, secret.expose_secret())
                .map_err(|why| Unkeyed::Secret { why })?,
        })
    }
}

atomos_error::error! {
    /// Why a message could not be signed.
    #[derive(Debug)]
    pub enum Unsigned {
        /// It is no message a signature can be framed in.
        #[error("the message could not be framed with its signature")]
        Malformed(#[from] atomos_dns::Error),
        /// The key refused to make its MAC. Its reason is not kept: a cause
        /// that could say the secret's input stays out of an error (§6).
        #[error("the message could not be signed with the key")]
        Refused,
    }
}

atomos_error::error! {
    /// Why an answer is not believed.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Unbelieved {
        /// It carries no signature.
        #[error("the answer is not signed")]
        Unsigned,
        /// It is signed with another key or another algorithm.
        #[error("the answer is signed with {0}, not with this key")]
        Stranger(String),
        /// Its signature is not the one this key makes over it.
        #[error("the answer's signature is not this key's")]
        Forged,
        /// It was signed outside the fudge of now.
        #[error("the answer was signed at {signed}, and it is {now} here")]
        Late {
            /// When it says it was signed.
            signed: u64,
            /// What the clock here says.
            now: u64,
        },
        /// The server's own TSIG error: it did not believe the request, and will
        /// not until somebody changes the key here or there.
        #[error("the server did not believe the request: {0}")]
        Refused(&'static str),
        /// The server's BADTIME: the request was signed at a time too far from
        /// its own, which a clock set right since mends by itself.
        #[error("the server says the clocks are too far apart; it is {now} here")]
        Clocks {
            /// What the clock here says.
            now: u64,
        },
        /// It is not a DNS message.
        #[error("the answer is no DNS message")]
        Malformed(#[from] atomos_dns::Error),
    }
}

/// `message`, complete and unsigned, signed with `key` at `now`: the message
/// with its TSIG record, and the MAC an answer is signed over.
///
/// # Errors
///
/// [`Unsigned`] for a message shorter than its header or one that holds no
/// more records, a time beyond 48 bits, or a MAC the key refused to make.
pub fn sign(message: &[u8], key: &Key, now: u64) -> Result<(Vec<u8>, Vec<u8>), Unsigned> {
    let mut signature = Signature {
        algorithm: hmac_sha256(),
        signed: now,
        fudge: FUDGE,
        mac: Vec::new(),
        original_id: message
            .get(0..2)
            .map_or(0, |id| u16::from_be_bytes([id[0], id[1]])),
        error: 0,
        other: Vec::new(),
    };
    let tag: [u8; mac::LENGTH] = key
        .secret
        .sign(&framing::covered(None, message, &key.name, &signature)?)
        .map_err(|_| Unsigned::Refused)?;
    signature.mac = tag.to_vec();
    let signed = framing::signed(message, &key.name, &signature)?;
    Ok((signed, signature.mac))
}

/// Believe `answer` only where `key` signed it, at a time within the fudge of
/// `now`, over the request whose MAC was `request`.
///
/// # Errors
///
/// [`Unbelieved`], saying why not.
pub fn verify(answer: &[u8], key: &Key, request: &[u8], now: u64) -> Result<(), Unbelieved> {
    let signed = framing::read(answer)?.ok_or(Unbelieved::Unsigned)?;
    let signature = &signed.signature;
    if signed.key != key.name || signature.algorithm != hmac_sha256() {
        return Err(Unbelieved::Stranger(format!(
            "{} {}",
            signed.key, signature.algorithm
        )));
    }
    // An error is answered unsigned where the server could not believe the
    // request (RFC 8945 §5.3.2), so it is read before the signature is.
    match signature.error {
        0 => {}
        BADSIG => {
            return Err(Unbelieved::Refused(
                "BADSIG, it was signed with another key or not as this one signs",
            ));
        }
        BADKEY => return Err(Unbelieved::Refused("BADKEY, it does not know the key")),
        BADTIME => return Err(Unbelieved::Clocks { now }),
        _ => {
            return Err(Unbelieved::Refused(
                "a TSIG error this client does not know",
            ));
        }
    }
    // Compared in constant time, as a MAC is, and whole: this client takes
    // no truncated MAC, which RFC 8945 section 5.2.2.1 leaves to local
    // policy.
    let covered = framing::covered(Some(request), &signed.unsigned, &signed.key, signature)?;
    let verified = key
        .secret
        .verify::<{ mac::LENGTH }>(&covered, &signature.mac);
    if !verified.map_err(|_| Unbelieved::Forged)? {
        return Err(Unbelieved::Forged);
    }
    let fudge = u64::from(signature.fudge);
    if signature.signed.abs_diff(now) > fudge {
        return Err(Unbelieved::Late {
            signed: signature.signed,
            now,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::digest::Sha2;
    use atomos_cryptography::mac;

    use super::{Key, Unkeyed, sign, verify};
    use crate::update;

    fn key() -> Key {
        Key::new(
            "office-update.example.net",
            &atomos_secret::bytes(b"0123456789abcdef0123456789abcdef"),
        )
        .expect("a key")
    }

    /// The update, signed at `now`: its MAC, which an answer is signed over.
    fn request(now: u64) -> Vec<u8> {
        let message = update::message(
            0x4242,
            "example.com",
            "office.example.com",
            std::net::Ipv4Addr::new(203, 0, 113, 7),
        )
        .expect("a message");
        sign(&message, &key(), now).expect("signed").1
    }

    #[test]
    fn a_key_is_named_by_a_name_that_is_not_the_root() {
        let secret = atomos_secret::bytes(b"0123456789abcdef0123456789abcdef");
        for root in ["", "."] {
            assert!(
                matches!(Key::new(root, &secret), Err(Unkeyed::Root)),
                "{root:?}"
            );
        }
        assert!(matches!(
            Key::new("office..example.net", &secret),
            Err(Unkeyed::Name(_))
        ));
        assert!(Key::new("Office-Update.Example.net.", &secret).is_ok());
    }

    /// Verifies: REQ-CRYPTO-166, REQ-CRYPTO-17. Technique: boundary. Oracle: specification.
    ///
    /// The program holds a provider's secret, decoded, to the MAC's floor
    /// before anything is keyed: 31 bytes refused, said by the length and
    /// the act that makes a longer one and never the value, and 32 taken,
    /// signing an update with HMAC-SHA256 (RFC 8945 section 6); a secret
    /// of 16 bytes, of one and of none refused alike. The MAC itself still
    /// keys a foreign length ([`mac::Key::over`]): the floor is the
    /// reading's, not the MAC's.
    #[test]
    fn a_provider_s_secret_under_the_mac_s_floor_is_refused_before_it_is_keyed() {
        let message = update::message(
            1,
            "example.com",
            "office.example.com",
            std::net::Ipv4Addr::new(203, 0, 113, 7),
        )
        .expect("a message");
        let named = "office-update.example.net";
        let key = Key::new(named, &atomos_secret::bytes(&[0x5a; 32])).expect("32 bytes");
        let (_, tag) = sign(&message, &key, 1_760_000_000).expect("signed");
        assert_eq!(tag.len(), 32);
        let Err(refused) = Key::new(named, &atomos_secret::bytes(&[0x5a; 31])) else {
            panic!("31 bytes taken");
        };
        assert!(matches!(refused, Unkeyed::Short { length: 31 }));
        let said = refused.to_string();
        for part in [
            "the TSIG secret is 31 bytes; at least 32 are needed (REQ-CRYPTO-166)",
            "ask the DNS provider for a secret of at least 32 bytes",
            "`tsig-keygen -a hmac-sha256`",
            "`atomos vault set <entry>`",
        ] {
            assert!(said.contains(part), "{part:?} in {said}");
        }
        assert!(!said.contains("ZZZZ"), "{said}");
        for (secret, length) in [(&[7; 16][..], 16), (&b"0"[..], 1), (&b""[..], 0)] {
            assert!(matches!(
                Key::new(named, &atomos_secret::bytes(secret)),
                Err(Unkeyed::Short { length: found }) if found == length
            ));
        }
        for foreign in [&[7; 16][..], &b"0"[..]] {
            assert!(mac::Key::over(Sha2::Sha256, foreign).is_ok());
        }
    }

    #[test]
    fn a_message_shorter_than_its_header_is_not_signed() {
        assert!(sign(&[0; 11], &key(), 0).is_err());
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn no_answer_makes_the_verifier_panic(
            answer in proptest::collection::vec(proptest::num::u8::ANY, 0..400),
            now in proptest::num::u64::ANY,
        ) {
            let _ = verify(&answer, &key(), &request(1_760_000_000), now);
        }

        #[test]
        fn a_signed_update_is_the_message_and_one_record_more(
            now in 0u64..(1 << 48),
        ) {
            let message = update::message(
                1,
                "example.com",
                "office.example.com",
                std::net::Ipv4Addr::new(203, 0, 113, 7),
            )
            .expect("a message");
            let (signed, mac) = sign(&message, &key(), now).expect("signed");
            proptest::prop_assert_eq!(&signed[12..message.len()], &message[12..]);
            proptest::prop_assert_eq!(&signed[..10], &message[..10]);
            proptest::prop_assert_eq!(signed[11], message[11] + 1);
            proptest::prop_assert_eq!(mac.len(), 32);
        }
    }
}
