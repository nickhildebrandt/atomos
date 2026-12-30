// SPDX-License-Identifier: Apache-2.0

//! How the session proves to the access concentrator who it is: the
//! owner's policy for the method (A-7, M4.29) -- what LCP agrees to when
//! the concentrator names one -- and the peer's side of PAP (RFC 1334) and
//! CHAP with MD5 (RFC 1994) once it is agreed.
//!
//! The methods admitted are the network plan's one definition of them
//! ([`Authentication`]). CHAP with MD5 is the standard, the strongest
//! method a provider's concentrator speaks: the password never crosses the
//! line. PAP sends it in the clear, so it is Naked, CHAP suggested in its
//! place, and agreed only where the set admits it -- the configuration
//! acknowledges [`PAP_ACKNOWLEDGEMENT`] -- and then only after the
//! concentrator, Naked once, asked for PAP again: a concentrator that takes
//! either gets CHAP. MS-CHAPv1 and EAP-MD5 are never agreed to, nor parsed
//! (M4.29); MS-CHAPv2 and every other method are not spoken here
//! ([Q-547](../../../docs/QUESTIONS.md)'s answer). A suggestion is never
//! a weaker method than the one refused: it is CHAP with MD5, always.
//!
//! A refusal the concentrator persists in ends as a [`Failure`] naming the
//! method -- and, for PAP, the acknowledgement that would admit it.

use atomos_cryptography::chap;
use atomos_network_plan::{Authentication, PAP_ACKNOWLEDGEMENT};
use atomos_pppoe::ppp::chap::code as chap_code;
use atomos_pppoe::ppp::{self, Method, control, pap, protocol};

use crate::{Error, Failure, Packet};

/// What LCP makes of the Authentication-Protocol option the concentrator
/// asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    /// Agreed to.
    Agree,
    /// Naked, CHAP with MD5 suggested instead.
    Suggest,
}

/// The policy, applied option by option, and what the concentrator asked
/// for that it refused.
#[derive(Debug, Clone)]
pub(crate) struct Policy {
    authentication: Authentication,
    /// Whether acknowledged PAP was asked for and Naked once in this
    /// negotiation.
    pap_naked: bool,
    /// The method last asked for and refused: what a failure names.
    refused: Option<Method>,
}

impl Policy {
    /// The policy, PAP admitted where `authentication` admits it.
    pub(crate) fn new(authentication: Authentication) -> Self {
        Self {
            authentication,
            pap_naked: false,
            refused: None,
        }
    }

    /// What the concentrator's request for `method` is answered with.
    pub(crate) fn answer(&mut self, method: Method) -> Answer {
        match method {
            Method::ChapMd5 => {
                self.refused = None;
                Answer::Agree
            }
            // Acknowledged PAP is Naked once, so that a concentrator that
            // takes either gets CHAP, and agreed when asked again: the
            // policy refuses nothing, and a failure names no refusal. Once
            // is once the Nak was sent ([`Policy::pap_naked`]): a request
            // Rejected for another option suggested nothing.
            Method::Pap if self.authentication.admits_pap() => {
                self.refused = None;
                if self.pap_naked {
                    Answer::Agree
                } else {
                    Answer::Suggest
                }
            }
            _ => {
                self.refused = Some(method);
                Answer::Suggest
            }
        }
    }

    /// The method the concentrator asked for and was refused last, as the
    /// failure that ends a session it persisted in names it.
    pub(crate) fn failure(&self) -> Option<Failure> {
        self.refused.map(|method| Failure::MethodRefused { method })
    }

    /// The Nak that suggested CHAP in place of acknowledged PAP was sent:
    /// PAP asked for again is agreed.
    pub(crate) fn pap_naked(&mut self) {
        if self.authentication.admits_pap() {
            self.pap_naked = true;
        }
    }

    /// A new negotiation: LCP down, and up again.
    pub(crate) fn restart(&mut self) {
        self.pap_naked = false;
        self.refused = None;
    }
}

/// The method's words in a failure that names it: why it is refused, and
/// what admits it, where anything does.
pub(crate) fn refusal(method: Method) -> String {
    match method {
        Method::Pap => format!(
            "PAP sends the password in the clear on the provider's line, so a session takes it \
             only where the configuration acknowledges `{PAP_ACKNOWLEDGEMENT}` (A-7)"
        ),
        Method::MsChapV1 | Method::Eap => format!(
            "{method} is never agreed to: MS-CHAPv1's response falls to single DES keys, and \
             EAP-MD5 authenticates nobody to the machine and hands an eavesdropper what an \
             offline dictionary attack needs (M4.29)"
        ),
        Method::MsChapV2 => {
            "MS-CHAPv2 is not spoken: no provider atomos knows of asks for it alone (Q-547's \
             answer)"
                .to_owned()
        }
        Method::ChapMd5 | Method::Chap(_) | Method::Other(_) => {
            format!("{method} is not spoken here: CHAP with MD5 is, and PAP where acknowledged")
        }
    }
}

/// The peer's side of the method agreed, once LCP is open.
#[derive(Debug)]
pub(crate) enum Proof {
    /// PAP: our request, sent until it is answered (RFC 1334 section 2.1).
    Pap {
        /// The identifier of our request now.
        identifier: u8,
        /// Requests sent so far.
        sent: u8,
    },
    /// CHAP with MD5: the challenges answered, the last kept to send again
    /// where the same challenge comes again (RFC 1994 section 4.1).
    Chap {
        /// The last challenge's identifier and our response's data.
        answered: Option<(u8, Vec<u8>)>,
        /// Whether the concentrator said Success: later challenges are
        /// rechallenges, answered all the same.
        succeeded: bool,
    },
}

/// What an exchange of the method asks of the session.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Nothing, yet.
    Wait,
    /// This packet of the method's protocol to send: code, identifier and
    /// data.
    Send(Vec<u8>),
    /// The concentrator accepted us: its message, to be said.
    Accepted(Vec<u8>),
    /// The concentrator refused us.
    Refused(Failure),
}

/// What proves us: the account and its password, each within what PAP's
/// fields carry -- and so within CHAP's Name, which is wider. Made where a
/// client's settings are read, so that no request or response it writes
/// can be handed one that does not fit.
#[derive(Debug)]
pub(crate) struct Credentials {
    /// The account, as the provider issued it.
    account: pap::Field<Vec<u8>>,
    /// Its password.
    password: pap::Field<Password>,
}

/// A password, its bytes lent to the writer of the field that carries it
/// alone: printed as withheld.
#[derive(Debug)]
struct Password(atomos_secret::Bytes);

impl AsRef<[u8]> for Password {
    fn as_ref(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

impl Credentials {
    /// `account` and `password`, where PAP carries each.
    ///
    /// # Errors
    ///
    /// [`Error::Account`] or [`Error::Password`], for one longer than PAP's
    /// field.
    pub(crate) fn new(account: Vec<u8>, password: atomos_secret::Bytes) -> Result<Self, Error> {
        let account = pap::Field::new(account).map_err(|error| Error::Account {
            length: error.length,
        })?;
        let password = pap::Field::new(Password(password)).map_err(|error| Error::Password {
            length: error.length,
        })?;
        Ok(Self { account, password })
    }
}

impl Proof {
    /// The PAP request, `identifier` its first: what is sent first.
    pub(crate) fn pap(credentials: &Credentials, identifier: u8) -> (Self, Packet) {
        let proof = Self::Pap {
            identifier,
            sent: 1,
        };
        let request = pap_request(credentials, identifier);
        (proof, request)
    }

    /// CHAP's side, which waits for the challenge.
    pub(crate) fn chap() -> Self {
        Self::Chap {
            answered: None,
            succeeded: false,
        }
    }

    /// PAP's request sent again, the Restart timer having expired: `None`
    /// where it was sent Max-Configure times unanswered, or this is CHAP,
    /// whose concentrator challenges when it will.
    pub(crate) fn again(&mut self, credentials: &Credentials, most: u8) -> Option<Packet> {
        let Self::Pap { identifier, sent } = self else {
            return None;
        };
        if *sent >= most {
            return None;
        }
        *sent += 1;
        *identifier = identifier.wrapping_add(1);
        Some(pap_request(credentials, *identifier))
    }

    /// A packet of the method's `protocol` from the concentrator: answered
    /// where it is the method agreed's, and passed by otherwise -- a
    /// concentrator cannot talk the session out of the method it agreed
    /// to.
    pub(crate) fn answer(
        &mut self,
        protocol: ppp::Protocol,
        credentials: &Credentials,
        packet: &control::Packet<'_>,
    ) -> Step {
        match (protocol, self) {
            (protocol::PAP, Self::Pap { identifier, .. }) => pap_answer(*identifier, packet),
            (
                protocol::CHAP,
                Self::Chap {
                    answered,
                    succeeded,
                },
            ) => chap_answer(answered, succeeded, credentials, packet),
            _ => Step::Wait,
        }
    }
}

/// PAP's answer `packet` to our request `ours`: an Ack or a Nak of it.
fn pap_answer(ours: u8, packet: &control::Packet<'_>) -> Step {
    if packet.identifier != ours {
        return Step::Wait;
    }
    let message = pap::message(packet.data).to_vec();
    match packet.code {
        pap::code::ACK => Step::Accepted(message),
        pap::code::NAK => Step::Refused(Failure::AuthenticationRefused {
            method: Method::Pap,
            message: crate::escaped(&message),
        }),
        _ => Step::Wait,
    }
}

/// A CHAP `packet`, `answered` and `succeeded` so far: a challenge
/// answered, a Success or Failure taken.
fn chap_answer(
    answered: &mut Option<(u8, Vec<u8>)>,
    succeeded: &mut bool,
    credentials: &Credentials,
    packet: &control::Packet<'_>,
) -> Step {
    let identifier = packet.identifier;
    match packet.code {
        chap_code::CHALLENGE => {
            if let Some((last, response)) = answered
                .as_ref()
                .filter(|(last, _)| *last == identifier && !*succeeded)
            {
                // The same challenge again: our response was lost.
                return Step::Send(control::write(chap_code::RESPONSE, *last, response));
            }
            let Ok(challenge) = ppp::chap::read(packet.data) else {
                return Step::Wait;
            };
            let Ok(digest) = chap::response(
                identifier,
                &credentials.password.get_ref().0,
                challenge.value.slice(),
            ) else {
                return Step::Refused(Failure::NoMd5);
            };
            let response = ppp::chap::write(
                ppp::chap::Value::fixed(&digest),
                credentials.account.borrowed().widened(),
            );
            let sent = control::write(chap_code::RESPONSE, identifier, &response);
            *answered = Some((identifier, response));
            *succeeded = false;
            Step::Send(sent)
        }
        chap_code::SUCCESS | chap_code::FAILURE => {
            // The answer to our last response alone: one to nothing we sent
            // is no answer.
            if answered
                .as_ref()
                .is_none_or(|(last, _)| *last != identifier)
            {
                return Step::Wait;
            }
            let message = packet.data.to_vec();
            if packet.code == chap_code::FAILURE {
                return Step::Refused(Failure::AuthenticationRefused {
                    method: Method::ChapMd5,
                    message: crate::escaped(&message),
                });
            }
            if *succeeded {
                return Step::Wait;
            }
            *succeeded = true;
            Step::Accepted(message)
        }
        _ => Step::Wait,
    }
}

/// PAP's Authenticate-Request with `identifier`, as the PPP packet sent:
/// the whole of it -- the protocol field, the control packet's header, the
/// account and the password -- written once, at its length, into the
/// buffer the [`Packet`] owns and wipes, so that no other buffer ever
/// holds the password (decision 0156).
///
/// # Panics
///
/// Where a layer's writer refuses the slice this function made at the
/// length that layer's `length` gives: a defect of this function, which
/// no account or password can bring about (`ppp::length`,
/// `control::length` and `pap::length` are the writers' own measures, and
/// the account and password are bounded types).
fn pap_request(credentials: &Credentials, identifier: u8) -> Packet {
    let request = pap::Request {
        account: credentials.account.borrowed(),
        password: credentials.password.borrowed(),
    };
    let mut bytes = vec![0; ppp::length(control::length(pap::length(request)))];
    let written = ppp::write_into(protocol::PAP, &mut bytes)
        .and_then(|information| control::write_into(pap::code::REQUEST, identifier, information))
        .and_then(|data| pap::write_into(request, data));
    // Each slice was made as long as its writer's `length` says: a refusal
    // is a defect of this function, never of the credentials.
    assert!(
        written.is_ok(),
        "a layer's slice is not its length: {written:?}"
    );
    Packet::new(bytes)
}

#[cfg(test)]
mod tests {
    use atomos_pppoe::ppp::{self, control, pap, protocol};

    use super::{Credentials, pap_request};

    /// Verifies: REQ-NET-113, REQ-NET-151. Technique: boundary. Oracle:
    /// specification. PAP's request is written once, whole, into the
    /// packet that is sent, byte for byte as the codec's `Vec` forms write
    /// each layer apart: an account and a password of nought bytes, and of
    /// the 255 a length byte says at the most (RFC 1661 sections 2 and 5,
    /// RFC 1334 section 2.2.1).
    #[test]
    fn the_request_sent_is_the_frame_the_codec_writes_layer_by_layer() {
        for length in [0, pap::LONGEST] {
            let (account, password) = (vec![b'a'; length], vec![b'p'; length]);
            let credentials = Credentials::new(account.clone(), atomos_secret::bytes(&password))
                .expect("within PAP's fields");
            let request = pap::Request {
                account: pap::Field::new(account.as_slice()).expect("within a length byte"),
                password: pap::Field::new(password.as_slice()).expect("within a length byte"),
            };
            let layered = ppp::write(
                protocol::PAP,
                &control::write(pap::code::REQUEST, 0x42, &pap::write(request)),
            );
            let sent = pap_request(&credentials, 0x42);
            assert_eq!(sent.bytes(), layered);
            assert_eq!(sent.bytes().len(), 2 + 4 + 2 + 2 * length);
        }
    }
}
