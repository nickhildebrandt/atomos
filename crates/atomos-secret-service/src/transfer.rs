// SPDX-License-Identifier: Apache-2.0

//! The sessions a secret is transferred in, and which algorithm each may
//! use where (decision 0242).
//!
//! - **`dh-ietf1024-sha256-aes128-cbc-pkcs7`** is offered everywhere: a
//!   key agreed per session, every secret encrypted under it with a fresh
//!   IV (`atomos_cryptography::secret_service`). On the session bus it is
//!   the only one: any unconfined process of the person can make itself a
//!   monitor of that bus (`BecomeMonitor`) and read every message, and
//!   reads only ciphertext then.
//! - **`plain`** is refused on the session bus -- the specification lets a
//!   service refuse any algorithm (`org.freedesktop.DBus.Error.NotSupported`),
//!   and libsecret, asking for the encrypted one first, never falls back
//!   to it then -- and offered on the provider's own socket, where a
//!   message reaches the one process at the other end and nobody else.
//!
//! A session is its opener's: the bus connection that opened it, by the
//! unique name the bus gives it, or the connection to the provider's own
//! socket. Nobody else may use it, and it closes when its opener leaves.

use atomos_cryptography::secret_service::{ALGORITHM, Exchange, IV, TransferKey};
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_secret::{Buffer, Bytes, bytes};

/// The algorithm that sends a secret as it is.
pub const PLAIN: &str = "plain";

/// Who a session is, or a call came from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Peer {
    /// A connection to the session bus, by its unique name.
    Bus(String),
    /// A connection to the provider's own socket, by its number.
    Direct(u64),
}

impl Peer {
    /// Whether what it is sent crosses the session bus.
    #[must_use]
    pub const fn on_the_bus(&self) -> bool {
        matches!(self, Self::Bus(_))
    }

    /// What a record's field names it by: its unique name on the session
    /// bus, `:1.40`, which begins with a colon, or its number on the
    /// provider's socket, `1`.
    #[must_use]
    pub fn field(&self) -> String {
        match self {
            Self::Bus(name) => name.clone(),
            Self::Direct(number) => number.to_string(),
        }
    }
}

impl std::fmt::Display for Peer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bus(name) => write!(formatter, "{name} on the session bus"),
            Self::Direct(number) => {
                write!(formatter, "connection {number} to the provider's socket")
            }
        }
    }
}

/// Why a session was not opened, or a secret not passed through one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// An algorithm the provider does not speak there.
    #[error("{0}")]
    NotSupported(String),
    /// Arguments that are not the algorithm's.
    #[error("{0}")]
    InvalidArgs(String),
    /// A secret whose parameters are not the session's algorithm's.
    #[error("{0}")]
    Failed(String),
}

/// What could not be done, said with its causes.
fn failed(error: impl std::error::Error) -> Refusal {
    Refusal::Failed(atomos_error::said(&error))
}

/// What the caller gave that is not the algorithm's, said with its causes.
fn invalid(error: impl std::error::Error) -> Refusal {
    Refusal::InvalidArgs(atomos_error::said(&error))
}

/// A transfer session.
#[derive(Debug)]
pub struct Session {
    owner: Peer,
    key: Option<TransferKey>,
}

/// A secret as the API carries it: its session's path, its parameters,
/// its value and its content type.
#[derive(Debug)]
pub struct Carried<'a> {
    /// The session's path.
    pub session: &'a str,
    /// The parameters: the IV, or nothing.
    pub parameters: &'a [u8],
    /// The value, encrypted or not.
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
    /// [`Refusal::NotSupported`] for an algorithm not spoken where the
    /// owner is, [`Refusal::InvalidArgs`] for an input that is not the
    /// algorithm's, [`Refusal::Failed`] where no key could be made.
    pub fn open(algorithm: &str, input: &Value, owner: Peer) -> Result<(Self, Value), Refusal> {
        match algorithm {
            PLAIN if owner.on_the_bus() => Err(Refusal::NotSupported(format!(
                "{PLAIN} is refused on the session bus, which any process of the person may \
                 monitor; ask for {ALGORITHM}, or use the provider's own socket"
            ))),
            PLAIN => match input {
                Value::String(empty) if empty.is_empty() => {
                    Ok((Self { owner, key: None }, Value::from("")))
                }
                _ => Err(Refusal::InvalidArgs(format!(
                    "{PLAIN} takes an empty string as its input"
                ))),
            },
            ALGORITHM => {
                let theirs = byte_array(input).ok_or_else(|| {
                    Refusal::InvalidArgs(format!(
                        "{ALGORITHM} takes the client's public value as an array of bytes"
                    ))
                })?;
                let exchange = Exchange::new().map_err(failed)?;
                let key = exchange.agree(&theirs).map_err(invalid)?;
                let ours = exchange.public().map_err(failed)?;
                Ok((
                    Self {
                        owner,
                        key: Some(key),
                    },
                    bytes_value(&ours),
                ))
            }
            other => Err(Refusal::NotSupported(format!(
                "the algorithm {other:?} is not spoken; {ALGORITHM} is{}",
                if owner.on_the_bus() {
                    String::new()
                } else {
                    format!(", and {PLAIN}")
                }
            ))),
        }
    }

    /// Whose it is.
    #[must_use]
    pub const fn owner(&self) -> &Peer {
        &self.owner
    }

    /// `secret`, of `content_type`, as the API carries it through the
    /// session at `path`: `(oayays)`.
    ///
    /// # Errors
    ///
    /// [`Refusal::Failed`] where it could not be encrypted.
    pub fn carry(&self, path: &str, secret: &[u8], content_type: &str) -> Result<Value, Refusal> {
        let (parameters, value) = match &self.key {
            None => (Vec::new(), bytes_value(secret)),
            Some(key) => {
                let (iv, sealed) = key.encrypt(secret).map_err(failed)?;
                (iv.to_vec(), bytes_value(&sealed))
            }
        };
        let session = atomos_dbus::names::ObjectPath::read(path).map_err(failed)?;
        Ok(Value::Struct(vec![
            Value::from(session),
            bytes_value(&parameters),
            value,
            Value::from(content_type),
        ]))
    }

    /// The secret `carried` brings through this session.
    ///
    /// # Errors
    ///
    /// [`Refusal::Failed`] for parameters on a plain session,
    /// [`Refusal::InvalidArgs`] for a secret that does not decrypt.
    pub fn take(&self, carried: &Carried<'_>) -> Result<Bytes, Refusal> {
        match &self.key {
            None if carried.parameters.is_empty() => Ok(bytes(carried.value)),
            None => Err(Refusal::Failed(format!(
                "a {PLAIN} session's secret has no parameters"
            ))),
            Some(key) => key
                .decrypt(carried.parameters, carried.value)
                .map(|plain: Buffer| bytes(plain.expose_secret()))
                .map_err(|_| {
                    Refusal::InvalidArgs(format!(
                        "the secret did not decrypt under the session's key: its parameters must \
                         be a {IV}-byte IV, its value whole blocks"
                    ))
                }),
        }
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
        Peer::Bus(":1.7".to_owned())
    }

    #[test]
    fn plain_is_refused_on_the_bus_and_spoken_on_the_provider_s_socket() {
        let refused = Session::open(PLAIN, &Value::from(""), bus()).expect_err("refused");
        assert!(matches!(refused, Refusal::NotSupported(_)));
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with("plain is refused on the session bus"),
            "{said}"
        );
        let (session, output) =
            Session::open(PLAIN, &Value::from(""), Peer::Direct(1)).expect("opened");
        assert_eq!(output, Value::from(""));
        assert_eq!(session.owner(), &Peer::Direct(1));
        let carried = session
            .carry("/org/freedesktop/secrets/session/1", b"pw", "text/plain")
            .expect("carried");
        let fields = carried.fields().expect("a structure");
        assert_eq!(byte_array(&fields[2]), Some(b"pw".to_vec()));
        assert_eq!(byte_array(&fields[1]), Some(Vec::new()));
        let taken = session
            .take(&Carried {
                session: "/",
                parameters: &[],
                value: b"back",
                content_type: "",
            })
            .expect("taken");
        assert_eq!(taken.expose_secret(), b"back");
        let refused = session
            .take(&Carried {
                session: "/",
                parameters: b"iv",
                value: b"x",
                content_type: "",
            })
            .expect_err("refused");
        assert_eq!(
            refused,
            Refusal::Failed("a plain session's secret has no parameters".to_owned())
        );
        let refused =
            Session::open(PLAIN, &Value::from("x"), Peer::Direct(1)).expect_err("refused");
        assert!(matches!(refused, Refusal::InvalidArgs(_)));
    }

    /// Verifies: REQ-SECRETS-1. Technique: partition. Oracle: specification (an IV of 8 bytes
    /// refused as `InvalidArgs`).
    #[test]
    fn the_encrypted_transfer_is_spoken_everywhere_and_carries_only_ciphertext() {
        let client = Exchange::new().expect("a pair");
        let input = bytes_value(&client.public().expect("public"));
        let (session, output) = Session::open(ALGORITHM, &input, bus()).expect("opened");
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
    fn an_unknown_algorithm_is_refused_naming_those_spoken_there() {
        let refused = Session::open("rot13", &Value::from(""), bus()).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "the algorithm \"rot13\" is not spoken; dh-ietf1024-sha256-aes128-cbc-pkcs7 is"
        );
        let refused =
            Session::open("rot13", &Value::from(""), Peer::Direct(2)).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "the algorithm \"rot13\" is not spoken; dh-ietf1024-sha256-aes128-cbc-pkcs7 is, and plain"
        );
    }

    #[test]
    fn a_peer_says_where_it_is() {
        assert_eq!(bus().to_string(), ":1.7 on the session bus");
        assert_eq!(
            Peer::Direct(3).to_string(),
            "connection 3 to the provider's socket"
        );
        assert!(bus().on_the_bus() && !Peer::Direct(3).on_the_bus());
        assert_eq!(byte_array(&Value::from(1_u32)), None);
        assert_eq!(byte_array(&bytes_value(&[])), Some(Vec::new()));
        let strings =
            atomos_dbus::value::Array::new(atomos_dbus::signature::Type::String, Vec::new())
                .expect("an array");
        assert_eq!(byte_array(&Value::Array(strings)), None);
    }
}
