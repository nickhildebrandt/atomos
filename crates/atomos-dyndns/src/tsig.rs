// SPDX-License-Identifier: Apache-2.0

//! TSIG (RFC 8945): an update signed with the key the server shares, and its
//! answer believed only where it is signed with the same key over the request
//! it answers.
//!
//! HMAC-SHA256 alone: the algorithm RFC 8945 §6 says implementations must
//! support and the one `tsig-keygen` makes by default.

use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::sign::Signer;

use crate::wire::{self, CLASS_ANY, Malformed, TYPE_TSIG};

/// The algorithm, as the record names it.
pub const ALGORITHM: &str = "hmac-sha256";

/// How far apart the two clocks may be, in seconds: what RFC 8945 §5.2.3
/// recommends.
pub const FUDGE: u16 = 300;

/// A key the server shares: its name, as the server's configuration has it,
/// and the secret.
pub struct Key {
    name: String,
    secret: PKey<Private>,
}

impl std::fmt::Debug for Key {
    /// By its name: the secret is the secret.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Key")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// A secret OpenSSL could not hold as a key.
#[derive(Debug, thiserror::Error)]
#[error("the key: {why}")]
pub struct Unkeyed {
    /// What OpenSSL said.
    pub why: openssl::error::ErrorStack,
}

impl Key {
    /// The key `name`, from the secret's bytes.
    ///
    /// # Errors
    ///
    /// [`Unkeyed`], with what OpenSSL said, where it could not hold the
    /// secret as a key.
    pub fn new(name: &str, secret: &[u8]) -> Result<Self, Unkeyed> {
        Ok(Self {
            name: name.trim_end_matches('.').to_ascii_lowercase(),
            secret: PKey::hmac(secret).map_err(|why| Unkeyed { why })?,
        })
    }

    /// HMAC-SHA256 of `message` with this key, OpenSSL's (decision 0040).
    fn mac(&self, message: &[u8]) -> Result<Vec<u8>, openssl::error::ErrorStack> {
        let mut signer = Signer::new(MessageDigest::sha256(), &self.secret)?;
        signer.update(message)?;
        signer.sign_to_vec()
    }
}

/// Why an answer is not believed.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Unbelieved {
    /// It carries no signature, or not as its last record.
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
    #[error(transparent)]
    Malformed(#[from] Malformed),
}

/// `message`, complete and unsigned, signed with `key` at `now`: the message
/// with its TSIG record, and the MAC an answer is signed over.
///
/// # Errors
///
/// [`Malformed`] for a message shorter than its header, or a key name a
/// message cannot carry.
pub fn sign(message: &[u8], key: &Key, now: u64) -> Result<(Vec<u8>, Vec<u8>), Malformed> {
    if message.len() < wire::HEADER {
        return Err(Malformed("shorter than a header"));
    }
    let key_name = wire::name(&key.name)?;
    let algorithm = wire::name(ALGORITHM)?;
    let time = time48(now);
    let mut variables = key_name.clone();
    variables.extend_from_slice(&CLASS_ANY.to_be_bytes());
    variables.extend_from_slice(&0u32.to_be_bytes());
    variables.extend_from_slice(&algorithm);
    variables.extend_from_slice(&time);
    variables.extend_from_slice(&FUDGE.to_be_bytes());
    variables.extend_from_slice(&0u16.to_be_bytes());
    variables.extend_from_slice(&0u16.to_be_bytes());
    let mac = key
        .mac(&[message, &variables].concat())
        .map_err(|_| Malformed("it could not be signed with the key"))?;
    let mac = mac.as_slice();

    let mut data = algorithm;
    data.extend_from_slice(&time);
    data.extend_from_slice(&FUDGE.to_be_bytes());
    data.extend_from_slice(&u16::try_from(mac.len()).unwrap_or(0).to_be_bytes());
    data.extend_from_slice(mac);
    data.extend_from_slice(&message[0..2]);
    data.extend_from_slice(&0u16.to_be_bytes());
    data.extend_from_slice(&0u16.to_be_bytes());

    let mut signed = message.to_vec();
    let additional = u16::from_be_bytes([signed[10], signed[11]]).wrapping_add(1);
    signed[10..12].copy_from_slice(&additional.to_be_bytes());
    signed.extend_from_slice(&key_name);
    signed.extend_from_slice(&TYPE_TSIG.to_be_bytes());
    signed.extend_from_slice(&CLASS_ANY.to_be_bytes());
    signed.extend_from_slice(&0u32.to_be_bytes());
    signed.extend_from_slice(
        &u16::try_from(data.len())
            .map_err(|_| Malformed("a signature too long for its record"))?
            .to_be_bytes(),
    );
    signed.extend_from_slice(&data);
    Ok((signed, mac.to_vec()))
}

/// Believe `answer` only where `key` signed it, at a time within the fudge of
/// `now`, over the request whose MAC was `request`.
///
/// # Errors
///
/// [`Unbelieved`], saying why not.
pub fn verify(answer: &[u8], key: &Key, request: &[u8], now: u64) -> Result<(), Unbelieved> {
    let [_, _, additional] = wire::records(answer)?;
    let record = additional
        .last()
        .filter(|record| record.kind == TYPE_TSIG && record.class == CLASS_ANY)
        .ok_or(Unbelieved::Unsigned)?;
    let data = &answer[record.data.clone()];
    let (algorithm, mut at) = wire::read_name(answer, record.data.start)?;
    at -= record.data.start;
    let field = |from: usize, length: usize| {
        data.get(from..from + length)
            .ok_or(Malformed("a signature cut short"))
    };
    if record.name != key.name || algorithm != ALGORITHM {
        return Err(Unbelieved::Stranger(format!("{} {algorithm}", record.name)));
    }
    let time = field(at, 6)?;
    let fudge = field(at + 6, 2)?;
    let size = usize::from(u16::from_be_bytes(
        field(at + 8, 2)?.try_into().unwrap_or([0; 2]),
    ));
    let mac = field(at + 10, size)?;
    let rest = at + 10 + size;
    let original = field(rest, 2)?;
    let error = u16::from_be_bytes(field(rest + 2, 2)?.try_into().unwrap_or([0; 2]));
    let other_length = usize::from(u16::from_be_bytes(
        field(rest + 4, 2)?.try_into().unwrap_or([0; 2]),
    ));
    let other = field(rest + 6, other_length)?;
    // An error is answered unsigned where the server could not believe the
    // request (RFC 8945 §5.3.2), so it is read before the signature is.
    match error {
        0 => {}
        16 => {
            return Err(Unbelieved::Refused(
                "BADSIG, it was signed with another key or not as this one signs",
            ));
        }
        17 => return Err(Unbelieved::Refused("BADKEY, it does not know the key")),
        18 => return Err(Unbelieved::Clocks { now }),
        _ => {
            return Err(Unbelieved::Refused(
                "a TSIG error this client does not know",
            ));
        }
    }

    // The answer as it was before it was signed: without its signature, one
    // record fewer, and the request's id where it had been changed.
    let mut unsigned = answer[..record.start].to_vec();
    let additional = u16::from_be_bytes([unsigned[10], unsigned[11]]).wrapping_sub(1);
    unsigned[10..12].copy_from_slice(&additional.to_be_bytes());
    unsigned[0..2].copy_from_slice(original);

    let mut digested = u16::try_from(request.len())
        .unwrap_or(0)
        .to_be_bytes()
        .to_vec();
    digested.extend_from_slice(request);
    digested.extend_from_slice(&unsigned);
    digested.extend_from_slice(&wire::name(&key.name)?);
    digested.extend_from_slice(&CLASS_ANY.to_be_bytes());
    digested.extend_from_slice(&0u32.to_be_bytes());
    digested.extend_from_slice(&wire::name(ALGORITHM)?);
    digested.extend_from_slice(time);
    digested.extend_from_slice(fudge);
    digested.extend_from_slice(&error.to_be_bytes());
    digested.extend_from_slice(&u16::try_from(other.len()).unwrap_or(0).to_be_bytes());
    digested.extend_from_slice(other);
    let made = key.mac(&digested).map_err(|_| Unbelieved::Forged)?;
    // Compared in constant time, as a MAC is.
    if made.len() != mac.len() || !openssl::memcmp::eq(&made, mac) {
        return Err(Unbelieved::Forged);
    }

    let signed = time
        .iter()
        .fold(0u64, |value, byte| value << 8 | u64::from(*byte));
    let fudge = u64::from(u16::from_be_bytes(fudge.try_into().unwrap_or([0; 2])));
    if signed.abs_diff(now) > fudge {
        return Err(Unbelieved::Late { signed, now });
    }
    Ok(())
}

/// A time as TSIG writes it: 48 bits, seconds since 1970.
fn time48(seconds: u64) -> [u8; 6] {
    let bytes = seconds.to_be_bytes();
    [bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]]
}

#[cfg(test)]
mod tests {
    use super::{Key, sign, verify};
    use crate::update;

    fn key() -> Key {
        Key::new(
            "office-update.example.net",
            b"0123456789abcdef0123456789abcdef",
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
    fn a_message_shorter_than_its_header_is_not_signed() {
        assert!(sign(&[0; 11], &key(), 0).is_err());
    }

    proptest::proptest! {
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
