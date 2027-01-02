// SPDX-License-Identifier: Apache-2.0

//! The sessions a secret is transferred in, and the one algorithm they
//! speak (decision 0242).
//!
//! - **`dh-ietf1024-sha256-aes128-cbc-pkcs7`** is the one spoken: a key
//!   agreed per session, every secret encrypted under it with a fresh IV
//!   (`atomos_cryptography::secret_service`). Any unconfined process of the
//!   person can make itself a monitor of the session bus (`BecomeMonitor`)
//!   and read every message, and reads only ciphertext then.
//! - **`plain`** is refused -- the specification lets a service refuse any
//!   algorithm (`org.freedesktop.DBus.Error.NotSupported`), and libsecret,
//!   asking for the encrypted one first, never falls back to it then.
//!
//! A session is its opener's: the bus connection that opened it, by the
//! unique name the bus gives it. Nobody else may use it, and it closes when
//! its opener leaves.

use atomos_cryptography::secret_service::{ALGORITHM, Exchange, IV, TransferKey};
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_secret::{Buffer, Bytes, bytes};

/// The algorithm that would send a secret as it is: refused.
pub const PLAIN: &str = "plain";

/// Who a session is, or a call came from: a connection to the session
/// bus, by the unique name the bus gives it, `:1.40`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Peer(pub String);

impl Peer {
    /// What a record's field names it by: its unique name on the session
    /// bus, `:1.40`.
    #[must_use]
    pub fn field(&self) -> String {
        self.0.clone()
    }
}

impl std::fmt::Display for Peer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} on the session bus", self.0)
    }
}

atomos_error::error! {
    /// Why a session was not opened, or a secret not passed through one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// An algorithm the provider does not speak.
        #[error("{0}")]
        NotSupported(String),
        /// Arguments that are not the algorithm's.
        #[error("{0}")]
        InvalidArgs(String),
        /// What could not be done.
        #[error("{0}")]
        Failed(String),
    }
}

/// What could not be done, said with its causes.
fn failed(error: impl std::error::Error) -> Refusal {
    Refusal::Failed(atomos_error::said(&error))
}

/// What the caller gave that is not the algorithm's, said with its causes.
fn invalid(error: impl std::error::Error) -> Refusal {
    Refusal::InvalidArgs(atomos_error::said(&error))
}

/// A transfer session: its opener, and the key agreed with it.
#[derive(Debug)]
pub struct Session {
    owner: Peer,
    key: TransferKey,
}

/// A secret as the API carries it: its session's path, its parameters,
/// its value and its content type.
#[derive(Debug)]
pub struct Carried<'a> {
    /// The session's path.
    pub session: &'a str,
    /// The parameters: the IV.
    pub parameters: &'a [u8],
    /// The value, encrypted.
    pub value: &'a [u8],
    /// Its content type.
    pub content_type: &'a str,
}

impl Session {
    /// A session of `algorithm` opened by `owner`, whose input is `input`:
    /// the session, and the output to answer with.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotSupported`] for an algorithm not spoken,
    /// [`Refusal::InvalidArgs`] for an input that is not the algorithm's,
    /// [`Refusal::Failed`] where no key could be made.
    pub fn open(algorithm: &str, input: &Value, owner: Peer) -> Result<(Self, Value), Refusal> {
        match algorithm {
            ALGORITHM => {
                let theirs = byte_array(input).ok_or_else(|| {
                    Refusal::InvalidArgs(format!(
                        "{ALGORITHM} takes the client's public value as an array of bytes"
                    ))
                })?;
                let exchange = Exchange::new().map_err(failed)?;
                let key = exchange.agree(&theirs).map_err(invalid)?;
                let ours = exchange.public().map_err(failed)?;
                Ok((Self { owner, key }, bytes_value(&ours)))
            }
            PLAIN => Err(Refusal::NotSupported(format!(
                "{PLAIN} is refused: any process of the person may monitor the session bus; ask \
                 for {ALGORITHM}"
            ))),
            other => Err(Refusal::NotSupported(format!(
                "the algorithm {other:?} is not spoken; {ALGORITHM} is"
            ))),
        }
    }

    /// Whose it is.
    #[must_use]
    pub const fn owner(&self) -> &Peer {
        &self.owner
    }

    /// `secret`, of `content_type`, as the API carries it through the
    /// session at `path`, encrypted under the session's key with a fresh IV:
    /// `(oayays)`.
    ///
    /// # Errors
    ///
    /// [`Refusal::Failed`] where it could not be encrypted.
    pub fn carry(&self, path: &str, secret: &[u8], content_type: &str) -> Result<Value, Refusal> {
        let (iv, sealed) = self.key.encrypt(secret).map_err(failed)?;
        let session = atomos_dbus::names::ObjectPath::read(path).map_err(failed)?;
        Ok(Value::Struct(vec![
            Value::from(session),
            bytes_value(&iv),
            bytes_value(&sealed),
            Value::from(content_type),
        ]))
    }

    /// The secret `carried` brings through this session.
    ///
    /// # Errors
    ///
    /// [`Refusal::InvalidArgs`] for a secret that does not decrypt.
    pub fn take(&self, carried: &Carried<'_>) -> Result<Bytes, Refusal> {
        self.key
            .decrypt(carried.parameters, carried.value)
            .map(|plain: Buffer| bytes(plain.expose_secret()))
            .map_err(|_| {
                Refusal::InvalidArgs(format!(
                    "the secret did not decrypt under the session's key: its parameters must be a \
                     {IV}-byte IV, its value whole blocks"
                ))
            })
    }
}

/// An array of bytes, as the API carries public values and secrets.
#[must_use]
pub fn bytes_value(bytes: &[u8]) -> Value {
    Value::Array(Array::of_bytes(bytes))
}

/// The bytes of an array of bytes, `None` for any other value.
#[must_use]
pub fn byte_array(value: &Value) -> Option<Vec<u8>> {
    if value.type_of() != Type::Array(Box::new(Type::Byte)) {
        return None;
    }
    value.array()?.items().iter().map(Value::byte).collect()
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::secret_service::{ALGORITHM, Exchange};
    use atomos_dbus::value::Value;

    use super::{Carried, PLAIN, Peer, Refusal, Session, byte_array, bytes_value, failed, invalid};

    #[test]
    fn what_could_not_be_done_and_what_was_given_wrong_are_said_with_their_causes() {
        assert_eq!(
            failed(std::io::Error::other("the cause")),
            Refusal::Failed("the cause".to_owned())
        );
        assert_eq!(
            invalid(std::io::Error::other("the cause")),
            Refusal::InvalidArgs("the cause".to_owned())
        );
    }

    fn bus() -> Peer {
        Peer(":1.7".to_owned())
    }

    #[test]
    fn plain_is_refused_naming_the_algorithm_spoken() {
        for input in [Value::from(""), Value::from("x")] {
            let refused = Session::open(PLAIN, &input, bus()).expect_err("refused");
            assert_eq!(
                refused,
                Refusal::NotSupported(
                    "plain is refused: any process of the person may monitor the session bus; \
                     ask for dh-ietf1024-sha256-aes128-cbc-pkcs7"
                        .to_owned()
                )
            );
        }
    }

    #[test]
    fn the_encrypted_transfer_carries_only_ciphertext() {
        let client = Exchange::new().expect("a pair");
        let input = bytes_value(&client.public().expect("public"));
        let (session, output) = Session::open(ALGORITHM, &input, bus()).expect("opened");
        assert_eq!(session.owner(), &bus());
        let key = client
            .agree(&byte_array(&output).expect("bytes"))
            .expect("agreed");
        let carried = session
            .carry(
                "/org/freedesktop/secrets/session/2",
                b"a password",
                "text/plain",
            )
            .expect("carried");
        let fields = carried.fields().expect("a structure");
        let iv = byte_array(&fields[1]).expect("an IV");
        let sealed = byte_array(&fields[2]).expect("a value");
        assert!(!sealed.windows(10).any(|window| window == b"a password"));
        assert_eq!(
            key.decrypt(&iv, &sealed)
                .expect("decrypted")
                .expose_secret(),
            b"a password"
        );
        // A path that is none is refused, never carried.
        assert!(matches!(
            session.carry("no path", b"a password", "text/plain"),
            Err(Refusal::Failed(_))
        ));
        let (iv, sealed) = key.encrypt(b"sent back").expect("encrypted");
        let taken = session
            .take(&Carried {
                session: "/",
                parameters: &iv,
                value: &sealed,
                content_type: "",
            })
            .expect("taken");
        assert_eq!(taken.expose_secret(), b"sent back");
        let refused = session
            .take(&Carried {
                session: "/",
                parameters: &iv[..8],
                value: &sealed,
                content_type: "",
            })
            .expect_err("refused");
        assert!(matches!(refused, Refusal::InvalidArgs(_)));
        for input in [Value::from("x"), bytes_value(&[1]), bytes_value(&[])] {
            let refused = Session::open(ALGORITHM, &input, bus()).expect_err("refused");
            assert!(matches!(refused, Refusal::InvalidArgs(_)), "{input:?}");
        }
    }

    #[test]
    fn an_unknown_algorithm_is_refused_naming_the_one_spoken() {
        let refused = Session::open("rot13", &Value::from(""), bus()).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "the algorithm \"rot13\" is not spoken; dh-ietf1024-sha256-aes128-cbc-pkcs7 is"
        );
    }

    #[test]
    fn a_peer_says_where_it_is() {
        assert_eq!(bus().to_string(), ":1.7 on the session bus");
        assert_eq!(bus().field(), ":1.7");
        assert_eq!(byte_array(&Value::from(1_u32)), None);
        assert_eq!(byte_array(&bytes_value(&[])), Some(Vec::new()));
        let strings =
            atomos_dbus::value::Array::new(atomos_dbus::signature::Type::String, Vec::new())
                .expect("an array");
        assert_eq!(byte_array(&Value::Array(strings)), None);
    }
}
