// SPDX-License-Identifier: Apache-2.0

//! The issuer's interface, `de.ts13.atomos.InstanceIssuer` (its
//! description is `data/de.ts13.atomos.InstanceIssuer.varlink`): the hop
//! from the node's listener to its issuer. That hop is a call between two
//! system services of the node, and speaks Varlink, as every system
//! service of atomos does (the owner's rule, 2026-12-20); the hop between
//! the instance and the node is the frames' (decision 0374).
//!
//! [`call`] writes the call that asks the issuer an instance's request,
//! the instance named by the context ID the host's kernel reported for its
//! connection. [`answer`] reads the issuer's reply to it into the
//! [`Answer`] the instance is handed, held to the bounds of the frame that
//! carries it: nothing the issuer says reaches the instance but an answer
//! of the channel. The TPM's structures travel as the TPM wrote them, each
//! in standard base64, padded, on one line (RFC 4648 section 4) -- one
//! encoding of each, which the reader holds to by writing what it read
//! again and comparing.

use atomos_json::{Map, Value};
use atomos_varlink::message::{Call, Reply};
use atomos_varlink::service::Interface;

use crate::message::{
    Answer, CERTIFICATE, CREDENTIAL, ENCRYPTED_SECRET, LONGEST_CHAIN, NONCE, Octets, Reason,
    Refusal, Request,
};
use crate::{Challenge, Issued};

/// The interface: its name, atomos's own (decision 0319), and its
/// description, which declares it.
pub const DEFINITION: Interface = Interface::new(
    atomos_namespace::name!("InstanceIssuer"),
    include_str!(concat!(
        "../data/",
        atomos_namespace::reverse_domain!("InstanceIssuer"),
        ".varlink"
    )),
);

/// The interface's name.
pub const INTERFACE: &str = DEFINITION.name().word();

/// Where the issuer listens: its runtime directory (roadmap M5.93), the
/// socket named for the interface (decision 0319).
pub const SOCKET: &str = atomos_namespace::varlink_socket!("atomos-issuer", "InstanceIssuer");

/// The method an enrolment is asked with.
pub const ENROL: &str = atomos_namespace::reverse_domain!("InstanceIssuer", "Enrol");

/// The method a proof is asked with.
pub const PROVE: &str = atomos_namespace::reverse_domain!("InstanceIssuer", "Prove");

/// The error a refused request is answered with.
pub const REFUSED: &str = atomos_namespace::reverse_domain!("InstanceIssuer", "Refused");

/// The longest reply the listener reads, NUL not counted: the longest
/// answer, a chain of [`LONGEST_CHAIN`] certificates of [`CERTIFICATE`]
/// bytes, is some 22 KiB in base64 and JSON.
pub const LONGEST: usize = 32 * 1024;

atomos_error::error! {
    /// Why the issuer's reply gives the instance no answer.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unanswered {
        /// The call failed with an error other than [`REFUSED`].
        #[error("the issuer failed the call with {error}")]
        Failed {
            /// The error, by its full name.
            error: String,
        },
        /// The reply's parameters are not the method's: one missing, of
        /// another type or not base64 as the interface writes it, or one the
        /// method does not answer.
        #[error("the reply's {parameter} is not the method's")]
        Parameter {
            /// The parameter.
            parameter: String,
        },
        /// A structure of bytes empty or past its bound.
        #[error("the reply's {parameter} is {length} bytes, outside 1 to {longest}")]
        Bounds {
            /// The parameter.
            parameter: &'static str,
            /// Its bytes.
            length: usize,
            /// Its bound.
            longest: usize,
        },
        /// A nonce of other than [`NONCE`] bytes.
        #[error("the reply's {parameter} is {length} bytes, not {NONCE}")]
        Nonce {
            /// The parameter.
            parameter: &'static str,
            /// Its bytes.
            length: usize,
        },
        /// A chain of no certificates, or more than [`LONGEST_CHAIN`].
        #[error("the reply carries {count} certificates, outside 1 to {LONGEST_CHAIN}")]
        Count {
            /// How many.
            count: usize,
        },
        /// A reason the interface's `Reason` does not have.
        #[error("no refusal is of reason {reason}")]
        Reason {
            /// The word the reply says.
            reason: String,
        },
    }
}

/// `bytes` as the interface writes them.
fn written(bytes: &[u8]) -> Value {
    Value::String(atomos_cryptography::base64::encode(bytes))
}

/// The call that asks the issuer `request`, as from the instance whose
/// context ID is `cid`.
#[must_use]
pub fn call(cid: u32, request: &Request) -> Call {
    let mut parameters = Map::new();
    parameters.insert("instance".to_owned(), Value::from(cid));
    let (method, fields): (&str, Vec<(&str, &[u8])>) = match request {
        Request::Enrolment(enrolment) => (
            ENROL,
            vec![
                (
                    "endorsement_certificate",
                    enrolment.endorsement_certificate.bytes(),
                ),
                ("attestation_key", enrolment.attestation_key.bytes()),
            ],
        ),
        Request::Proof(proof) => (
            PROVE,
            vec![
                ("credential_secret", proof.credential_secret.bytes()),
                ("instance_key", proof.instance_key.bytes()),
                ("certification", proof.certification.bytes()),
                (
                    "certification_signature",
                    proof.certification_signature.bytes(),
                ),
                ("quote", proof.quote.bytes()),
                ("quote_signature", proof.quote_signature.bytes()),
            ],
        ),
    };
    for (name, bytes) in fields {
        parameters.insert(name.to_owned(), written(bytes));
    }
    Call::new(method, parameters)
}

/// A reply's parameters, read one by one: each taken once, and none left
/// over at the end.
struct Parameters(Map<String, Value>);

impl Parameters {
    /// The string `parameter`.
    fn string(&mut self, parameter: &'static str) -> Result<String, Unanswered> {
        match self.0.remove(parameter) {
            Some(Value::String(text)) => Ok(text),
            _ => Err(Unanswered::Parameter {
                parameter: parameter.to_owned(),
            }),
        }
    }

    /// The bytes `parameter` writes in base64, as the interface writes
    /// them and no other way.
    fn bytes(&mut self, parameter: &'static str) -> Result<Vec<u8>, Unanswered> {
        let text = self.string(parameter)?;
        decoded(&text).ok_or(Unanswered::Parameter {
            parameter: parameter.to_owned(),
        })
    }

    /// The field `parameter`, of 1 to `LONGEST` bytes.
    fn octets<const LONGEST: usize>(
        &mut self,
        parameter: &'static str,
    ) -> Result<Octets<LONGEST>, Unanswered> {
        Octets::new(self.bytes(parameter)?).map_err(|refused| Unanswered::Bounds {
            parameter,
            length: refused.length,
            longest: refused.longest,
        })
    }

    /// The nonce `parameter`.
    fn nonce(&mut self, parameter: &'static str) -> Result<[u8; NONCE], Unanswered> {
        let bytes = self.bytes(parameter)?;
        let length = bytes.len();
        bytes
            .try_into()
            .map_err(|_| Unanswered::Nonce { parameter, length })
    }

    /// Every parameter taken.
    fn finished(self) -> Result<(), Unanswered> {
        match self.0.into_iter().next() {
            None => Ok(()),
            Some((parameter, _)) => Err(Unanswered::Parameter { parameter }),
        }
    }
}

/// The bytes `text` writes, where it is base64 as the interface writes it:
/// the one text an encoder writes of them
/// ([`atomos_cryptography::base64::decode`]).
fn decoded(text: &str) -> Option<Vec<u8>> {
    atomos_cryptography::base64::decode(text).ok()
}

/// The answer the issuer's `reply` to the call that asked `asked` gives the
/// instance.
///
/// # Errors
///
/// [`Unanswered`], where the reply is no answer of the channel: the call
/// failed otherwise than refused, or a parameter is not the method's or is
/// past its bound.
pub fn answer(asked: &Request, reply: &Reply) -> Result<Answer, Unanswered> {
    let mut parameters = Parameters(reply.parameters.clone());
    let answer = match (reply.error.as_deref(), asked) {
        (Some(REFUSED), _) => {
            let reason = parameters.string("reason")?;
            let reason = Reason::of_word(&reason).ok_or(Unanswered::Reason { reason })?;
            Answer::Refusal(Refusal { reason })
        }
        (Some(error), _) => {
            return Err(Unanswered::Failed {
                error: error.to_owned(),
            });
        }
        (None, Request::Enrolment(_)) => Answer::Challenge(Challenge {
            credential: parameters.octets::<CREDENTIAL>("credential")?,
            encrypted_secret: parameters.octets::<ENCRYPTED_SECRET>("encrypted_secret")?,
            certification_nonce: parameters.nonce("certification_nonce")?,
            quote_nonce: parameters.nonce("quote_nonce")?,
        }),
        (None, Request::Proof(_)) => {
            let Some(Value::Array(chain)) = parameters.0.remove("certificates") else {
                return Err(Unanswered::Parameter {
                    parameter: "certificates".to_owned(),
                });
            };
            let count = chain.len();
            let certificates = chain
                .into_iter()
                .map(|certificate| {
                    let mut one =
                        Parameters(Map::from_iter([("certificates".to_owned(), certificate)]));
                    one.octets::<CERTIFICATE>("certificates")
                })
                .collect::<Result<Vec<_>, _>>()?;
            Answer::Issued(Issued::new(certificates).map_err(|_| Unanswered::Count { count })?)
        }
    };
    parameters.finished()?;
    Ok(answer)
}
