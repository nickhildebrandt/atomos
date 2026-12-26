// SPDX-License-Identifier: Apache-2.0

//! What the server answers each packet with, decided and nothing done: the
//! one function [`handled`], whose verdict the connection writes.
//!
//! - **Status-Server** (RFC 5997 section 3) is answered by the server
//!   itself: an Access-Accept, which says it is alive and serves
//!   authentication. RADIUS/TLS's clients ask it as their watchdog
//!   (draft-ietf-radext-radiusdtls-bis-18 section 3.8).
//! - **An Access-Request** is handed to the [`Authentication`] the server
//!   is built with, with the [`Authenticator`] it came from, and answered
//!   by its [`Verdict`]: accepted, rejected, challenged, or Protocol-Error
//!   where it cannot be processed (RFC 9765 section 6.1). The answer
//!   carries the request's token and, after the verdict's attributes, its
//!   Proxy-State attributes in their order (RFC 2865 section 5.33).
//! - **A request of a service the server does not serve** --
//!   Accounting-Request, CoA-Request, Disconnect-Request -- is answered
//!   with Protocol-Error and the Error-Cause 406, Unsupported Extension
//!   (bis-18 section 3.7), so that its client stops waiting for it.
//! - **A packet that answers a request** is discarded: the server sends
//!   none, so it answers nothing (bis-18 section 3.12).
//!
//! An answer longer than a packet holds is told as Protocol-Error with the
//! Error-Cause 506, Resources Unavailable; where not even that fits, the
//! request is discarded, said.

use std::net::SocketAddr;

use atomos_radius::attribute::{Attribute, ErrorCause};
use atomos_radius::packet::{Code, Packet};

/// An authenticator the server admitted: the switch or access point whose
/// RADIUS requests a connection carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authenticator {
    /// The host names its certificate names, under the project domain.
    pub names: Vec<String>,
    /// Where it connected from.
    pub address: SocketAddr,
}

/// The verdict on an Access-Request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Accepted, with these attributes (RFC 2865 section 4.2).
    Accept(Vec<Attribute>),
    /// Rejected, with these attributes (RFC 2865 section 4.3).
    Reject(Vec<Attribute>),
    /// Challenged, with these attributes: the next request of the
    /// exchange is awaited (RFC 2865 section 4.4).
    Challenge(Vec<Attribute>),
    /// It cannot be processed, for this cause (RFC 9765 section 6.1).
    Unable(ErrorCause),
}

/// How the server judges an Access-Request: the method it authenticates by.
pub trait Authentication: Send + Sync {
    /// The verdict on `request`, an Access-Request `from` sent.
    fn verdict(&self, from: &Authenticator, request: &Packet) -> Verdict;
}

/// The authentication of a server that offers no method yet: every
/// Access-Request rejected. The server offers EAP-TLS alone (Q-348,
/// decision 0390), which the second part of roadmap M18.16 builds; until
/// then nobody is authenticated, and nobody is accepted.
#[derive(Debug, Clone, Copy, Default)]
pub struct Refusing;

impl Authentication for Refusing {
    fn verdict(&self, _from: &Authenticator, _request: &Packet) -> Verdict {
        Verdict::Reject(Vec::new())
    }
}

/// What becomes of a packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Handled {
    /// It is answered with this packet.
    Answered(Packet),
    /// It is discarded, for this reason, and the connection kept.
    Discarded(Discarded),
}

/// Why a packet is discarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Discarded {
    /// It answers a request, and the server sent none.
    #[error("a packet of {}, which answers no request of the server's", .0.word())]
    Unrequested(Code),
    /// No answer to it fits a packet, not even Protocol-Error.
    #[error("no answer to its {} fits a packet, not even Protocol-Error", .0.word())]
    Unanswerable(Code),
}

/// What becomes of `packet`, which `from` sent, under `authentication`.
#[must_use]
pub fn handled(
    packet: &Packet,
    from: &Authenticator,
    authentication: &dyn Authentication,
) -> Handled {
    let code = packet.code();
    let answer = match code {
        Code::StatusServer => packet.answer(Code::AccessAccept, Vec::new()),
        Code::AccessRequest => match authentication.verdict(from, packet) {
            Verdict::Accept(attributes) => packet.answer(Code::AccessAccept, attributes),
            Verdict::Reject(attributes) => packet.answer(Code::AccessReject, attributes),
            Verdict::Challenge(attributes) => packet.answer(Code::AccessChallenge, attributes),
            Verdict::Unable(cause) => unable(packet, cause),
        },
        Code::AccountingRequest | Code::CoaRequest | Code::DisconnectRequest => {
            unable(packet, ErrorCause::UNSUPPORTED_EXTENSION)
        }
        Code::AccessAccept
        | Code::AccessReject
        | Code::AccountingResponse
        | Code::AccessChallenge
        | Code::DisconnectAck
        | Code::DisconnectNak
        | Code::CoaAck
        | Code::CoaNak
        | Code::ProtocolError => return Handled::Discarded(Discarded::Unrequested(code)),
    };
    answer
        .or_else(|_| unable(packet, ErrorCause::RESOURCES_UNAVAILABLE))
        .map_or(
            Handled::Discarded(Discarded::Unanswerable(code)),
            Handled::Answered,
        )
}

/// Protocol-Error answering `packet`, with `cause` (RFC 9765 section 6.1).
fn unable(packet: &Packet, cause: ErrorCause) -> Result<Packet, atomos_radius::packet::Unmade> {
    packet.answer(Code::ProtocolError, vec![Attribute::ErrorCause(cause)])
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use atomos_radius::attribute::{Attribute, ErrorCause, Octets};
    use atomos_radius::packet::{Code, Packet, Token};

    use super::{Authentication, Authenticator, Discarded, Handled, Refusing, Verdict, handled};

    /// An authentication that gives one verdict.
    struct Giving(Verdict);

    impl Authentication for Giving {
        fn verdict(&self, _from: &Authenticator, _request: &Packet) -> Verdict {
            self.0.clone()
        }
    }

    fn switch() -> Authenticator {
        Authenticator {
            names: vec!["switch-1.example.test".to_owned()],
            address: SocketAddr::from((Ipv4Addr::LOCALHOST, 50_000)),
        }
    }

    /// A request of `code` carrying one Proxy-State.
    fn request(code: Code) -> Packet {
        Packet::new(code, Token([1, 2, 3, 4]), vec![proxy_state()]).expect("a request")
    }

    fn proxy_state() -> Attribute {
        Attribute::ProxyState(Octets::new(b"hop".to_vec()).expect("octets"))
    }

    /// The answer `handled` gives `packet` under `authentication`.
    fn answered(packet: &Packet, authentication: &dyn Authentication) -> Packet {
        match handled(packet, &switch(), authentication) {
            Handled::Answered(answer) => answer,
            Handled::Discarded(discarded) => panic!("discarded: {discarded}"),
        }
    }

    /// Verifies: RFC 5997 section 3 (Status-Server is answered with an
    /// Access-Accept carrying its token), whatever the authentication.
    #[test]
    fn status_server_is_answered_with_an_access_accept_by_the_server_itself() {
        let answer = answered(&request(Code::StatusServer), &Refusing);
        assert_eq!(answer.code(), Code::AccessAccept);
        assert_eq!(answer.token(), Token([1, 2, 3, 4]));
        assert_eq!(answer.attributes(), [proxy_state()]);
    }

    /// Verifies: decision 0390 (an Access-Request is answered by its
    /// verdict, with its token and Proxy-State; Protocol-Error where it
    /// cannot be processed). Technique: a partition per verdict.
    #[test]
    fn an_access_request_is_answered_by_its_authentication_s_verdict() {
        let state = Attribute::State(Octets::new(vec![7]).expect("octets"));
        for (verdict, code, first) in [
            (
                Verdict::Accept(vec![state.clone()]),
                Code::AccessAccept,
                Some(state.clone()),
            ),
            (Verdict::Reject(Vec::new()), Code::AccessReject, None),
            (
                Verdict::Challenge(vec![state.clone()]),
                Code::AccessChallenge,
                Some(state.clone()),
            ),
            (
                Verdict::Unable(ErrorCause::RESOURCES_UNAVAILABLE),
                Code::ProtocolError,
                Some(Attribute::ErrorCause(ErrorCause::RESOURCES_UNAVAILABLE)),
            ),
        ] {
            let answer = answered(&request(Code::AccessRequest), &Giving(verdict));
            assert_eq!(answer.code(), code);
            assert_eq!(answer.token(), Token([1, 2, 3, 4]));
            let expected: Vec<Attribute> = first.into_iter().chain([proxy_state()]).collect();
            assert_eq!(answer.attributes(), expected);
        }
    }

    /// Verifies: decision 0390, M18.16 part 1 (until EAP-TLS is built,
    /// nobody is accepted).
    #[test]
    fn the_server_without_a_method_rejects_every_access_request() {
        assert_eq!(
            answered(&request(Code::AccessRequest), &Refusing).code(),
            Code::AccessReject
        );
    }

    /// Verifies: draft-ietf-radext-radiusdtls-bis-18 section 3.7 (a
    /// request of a service the server does not serve is answered with
    /// Protocol-Error, Unsupported Extension). Technique: partition.
    #[test]
    fn a_request_of_a_service_not_served_is_answered_unsupported() {
        for code in [
            Code::AccountingRequest,
            Code::CoaRequest,
            Code::DisconnectRequest,
        ] {
            let answer = answered(&request(code), &Refusing);
            assert_eq!(answer.code(), Code::ProtocolError);
            assert_eq!(
                answer.attributes(),
                [
                    Attribute::ErrorCause(ErrorCause::UNSUPPORTED_EXTENSION),
                    proxy_state()
                ]
            );
        }
    }

    /// Verifies: bis-18 section 3.12 (a packet that answers no request of
    /// the server's is discarded). Technique: partition of the answers.
    #[test]
    fn every_answer_a_client_sends_is_discarded() {
        for code in [
            Code::AccessAccept,
            Code::AccessReject,
            Code::AccountingResponse,
            Code::AccessChallenge,
            Code::DisconnectAck,
            Code::DisconnectNak,
            Code::CoaAck,
            Code::CoaNak,
            Code::ProtocolError,
        ] {
            assert_eq!(
                handled(&request(code), &switch(), &Refusing),
                Handled::Discarded(Discarded::Unrequested(code))
            );
        }
        assert_eq!(
            Discarded::Unrequested(Code::CoaAck).to_string(),
            "a packet of CoA-ACK, which answers no request of the server's"
        );
    }

    /// Verifies: RFC 9765 section 6.1 (a verdict too long for a packet is
    /// told as Resources Unavailable; where not even that fits, the request
    /// is discarded). Technique: boundary of a packet's length.
    #[test]
    fn an_answer_too_long_for_a_packet_is_told_unavailable_or_discarded() {
        let full = Attribute::Class(Octets::new(vec![0; 253]).expect("octets"));
        let answer = answered(
            &request(Code::AccessRequest),
            &Giving(Verdict::Accept(vec![full; 16])),
        );
        assert_eq!(answer.code(), Code::ProtocolError);
        assert_eq!(
            answer.attributes()[0],
            Attribute::ErrorCause(ErrorCause::RESOURCES_UNAVAILABLE)
        );
        // Proxy-States that fill the request leave no room for an Error-Cause.
        let mut states =
            vec![Attribute::ProxyState(Octets::new(vec![0; 253]).expect("octets")); 15];
        states.push(Attribute::ProxyState(
            Octets::new(vec![0; 249]).expect("octets"),
        ));
        let crowded = Packet::new(Code::AccessRequest, Token([0; 4]), states).expect("4096 bytes");
        assert_eq!(crowded.bytes().len(), 4096);
        assert_eq!(
            handled(
                &crowded,
                &switch(),
                &Giving(Verdict::Reject(vec![full_reply()]))
            ),
            Handled::Discarded(Discarded::Unanswerable(Code::AccessRequest))
        );
    }

    fn full_reply() -> Attribute {
        Attribute::Class(Octets::new(vec![1]).expect("octets"))
    }
}
