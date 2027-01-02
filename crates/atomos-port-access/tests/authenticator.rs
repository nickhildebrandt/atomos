// SPDX-License-Identifier: Apache-2.0

//! The authenticator of one port, driven as its program drives it: the
//! frames a port hears, its link, the server's answers and the times it
//! asked to be woken at -- and what it asks: the PDUs it sends, the
//! requests to the server, the port opened and closed to each station.
//!
//! Each test names the requirement of decision 0433 it verifies
//! (REQ-NET-812 to REQ-NET-829, REQ-NET-885 and REQ-NET-886). Their
//! expected values come from RFC 4137's pass-through authenticator
//! (section 7 and Figure 12: every response to the server, every request
//! to the station, the server's Success or Failure passed on and none
//! made up, the server's verdict decides), RFC 3579 sections 2.1 and 2.6.3
//! (access by the RADIUS packet's type alone, no outcome made up), IEEE
//! 802.1X-2020 clause 8.9 and Figure 8-7 (EAPOL-Start counted against
//! `retryMax`), RFC 3748 section 4 (identifiers match), RFC 3580's
//! Session-Timeout and Termination-Action, RFC 5176 (a Disconnect ends the
//! session), research network-isolation section 3.2 (several stations,
//! sessions kept while RADIUS is down, no fail-open) and the times
//! decision 0433 states -- never from the code.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use atomos_port_access::authenticator::{
    Answer, Attempt, Closure, Configuration, Disregard, EAP_LONGEST, Failure, Input, Lifetime,
    Output, Port, Timers,
};
use atomos_port_access::eap::{self, Code, IDENTITY_LONGEST};
use atomos_port_access::eapol::{self, Kind, PAE_GROUP, Pdu, Station};
use proptest::prelude::*;

#[path = "authenticator/table.rs"]
mod table;

/// The station the tests authenticate.
const SUPPLICANT: Station = Station([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);

/// Another station on the same port, behind an unmanaged switch.
const NEIGHBOUR: Station = Station([0x52, 0x54, 0x00, 0x65, 0x43, 0x21]);

/// What the authenticator asks when it asks nothing.
const NOTHING: [Output; 0] = [];

/// No EAP packet sent.
const NO_PACKET: [(Station, Vec<u8>); 0] = [];

/// The type of EAP-TLS (RFC 5216), whose start a server's challenge
/// carries.
const EAP_TLS: u8 = 13;

/// The authenticator's times by default.
fn timers() -> Timers {
    Timers::default()
}

/// A port of the default configuration whose link operates, from the
/// start of time.
fn operating() -> Port {
    let mut port = Port::new(Configuration::default());
    port.step(Duration::ZERO, Input::Enabled);
    port
}

/// An EAPOL PDU of `kind` carrying `body`.
fn pdu(kind: Kind, body: &[u8]) -> Vec<u8> {
    eapol::write(kind, body).expect("a short body writes")
}

/// An EAPOL-EAP PDU carrying a response of `identifier`, of type `kind`,
/// with `data`.
fn response(identifier: u8, kind: u8, data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(5 + data.len()).expect("a short response");
    let mut packet = vec![Code::Response.octet(), identifier];
    packet.extend_from_slice(&length.to_be_bytes());
    packet.push(kind);
    packet.extend_from_slice(data);
    pdu(Kind::Eap, &packet)
}

/// A server's request of `identifier`, EAP-TLS's start.
fn challenge(identifier: u8) -> Vec<u8> {
    vec![Code::Request.octet(), identifier, 0, 6, EAP_TLS, 0x20]
}

/// A server's Success or Failure, `code`, of `identifier`: its header alone
/// (RFC 3748, section 4.2).
fn outcome(code: Code, identifier: u8) -> Vec<u8> {
    vec![code.octet(), identifier, 0, 4]
}

/// `attempt` of `SUPPLICANT` answered at the start of time by `answer`.
fn answering(attempt: Attempt, answer: Answer) -> Input<'static> {
    Input::Answered {
        station: SUPPLICANT,
        attempt,
        answer,
    }
}

/// `octets` heard from `from`.
fn heard(from: Station, octets: &[u8]) -> Input<'_> {
    Input::Received { from, octets }
}

/// The EAP packets sent, with where to.
fn sent(outputs: &[Output]) -> Vec<(Station, Vec<u8>)> {
    outputs
        .iter()
        .filter_map(|output| match output {
            Output::Transmit { to, pdu } => {
                let read = Pdu::read(pdu).expect("what is sent reads");
                assert_eq!(read.kind(), Kind::Eap, "only EAP is sent");
                assert_eq!(read.version(), eapol::VERSION);
                Some((*to, read.body().to_vec()))
            }
            _ => None,
        })
        .collect()
}

/// The request to the server, if one was made.
fn asked(outputs: &[Output]) -> Option<(Station, Attempt, Vec<u8>, Vec<u8>)> {
    outputs.iter().find_map(|output| match output {
        Output::Ask {
            station,
            attempt,
            identity,
            eap,
        } => Some((*station, *attempt, identity.clone(), eap.clone())),
        _ => None,
    })
}

/// Why each PDU heard was disregarded.
fn disregarded(outputs: &[Output]) -> Vec<Disregard> {
    outputs
        .iter()
        .filter_map(|output| match output {
            Output::Disregarded { disregard, .. } => Some(*disregard),
            _ => None,
        })
        .collect()
}

/// How each attempt asked of `attempt`'s number ended in `outputs`: its
/// Authorised, Failed and Withdraw.
fn endings(outputs: &[Output], attempt: Attempt) -> Vec<Output> {
    outputs
        .iter()
        .filter(|output| match output {
            Output::Authorised { attempt: ended, .. }
            | Output::Failed { attempt: ended, .. }
            | Output::Withdraw { attempt: ended, .. } => *ended == attempt,
            _ => false,
        })
        .cloned()
        .collect()
}

/// The time it asked to be woken at.
fn wake(outputs: &[Output]) -> Option<Duration> {
    outputs.iter().find_map(|output| match output {
        Output::Wake(at) => Some(*at),
        _ => None,
    })
}

/// `station` starts and gives its identity at `now`: the attempt the
/// server is asked under.
fn identified(port: &mut Port, now: Duration, station: Station) -> Attempt {
    let out = port.step(now, heard(station, &pdu(Kind::Start, &[])));
    let (to, request) = sent(&out).pop().expect("a Request/Identity");
    assert_eq!(to, station);
    let identifier = request[1];
    let out = port.step(
        now,
        heard(station, &response(identifier, eap::IDENTITY, b"device")),
    );
    let (from, attempt, identity, _) = asked(&out).expect("the server asked");
    assert_eq!((from, identity.as_slice()), (station, &b"device"[..]));
    attempt
}

/// `station` identified at `now`, and the server's challenge passed on to
/// it: the attempt, now awaiting the station.
fn challenged(port: &mut Port, now: Duration, station: Station) -> Attempt {
    let attempt = identified(port, now, station);
    let out = port.step(
        now,
        Input::Answered {
            station,
            attempt,
            answer: Answer::Challenge(challenge(7)),
        },
    );
    assert_eq!(sent(&out), [(station, challenge(7))]);
    attempt
}

/// The outputs of an Accept of `station`'s attempt at `now`, with
/// `lifetime`.
fn accepted(port: &mut Port, now: Duration, station: Station, lifetime: Lifetime) -> Vec<Output> {
    let attempt = identified(port, now, station);
    port.step(
        now,
        Input::Answered {
            station,
            attempt,
            answer: Answer::Accept {
                eap: None,
                lifetime,
            },
        },
    )
}

/// `station` authenticated at `now` with `lifetime`: its attempt.
fn admitted(port: &mut Port, now: Duration, station: Station, lifetime: Lifetime) -> Attempt {
    let attempt = identified(port, now, station);
    let out = port.step(
        now,
        Input::Answered {
            station,
            attempt,
            answer: Answer::Accept {
                eap: None,
                lifetime,
            },
        },
    );
    assert!(out.contains(&Output::Authorised { station, attempt }));
    attempt
}

/// Verifies: REQ-NET-819. Technique: state-transition. Oracle: specification.
/// The link coming up: the port asks the group for an identity, and asks
/// again every `txPeriod` while it knows no station.
#[test]
fn the_port_asks_the_group_while_it_knows_no_station() {
    let mut port = Port::new(Configuration::default());
    let out = port.step(Duration::ZERO, Input::Enabled);
    let group = sent(&out);
    assert_eq!(group.len(), 1);
    assert_eq!(group[0].0, PAE_GROUP);
    assert_eq!(
        eap::Packet::read(&group[0].1).expect("reads").kind(),
        Some(eap::IDENTITY)
    );
    assert_eq!(wake(&out), Some(timers().initiation));
    let again = port.step(timers().initiation, Input::Woken);
    assert_eq!(sent(&again)[0].0, PAE_GROUP);
    assert_ne!(sent(&again)[0].1[1], group[0].1[1], "a new identifier");
    let told_again = port.step(timers().initiation, Input::Enabled);
    assert_eq!(
        sent(&told_again),
        NO_PACKET,
        "an operating link told again asks nothing"
    );
}

/// Verifies: REQ-NET-813. Technique: partition. Oracle: specification.
/// A port whose link does not operate hears nothing.
#[test]
fn a_port_without_its_link_disregards_every_frame() {
    let mut port = Port::new(Configuration::default());
    let out = port.step(Duration::ZERO, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
    assert_eq!(disregarded(&out), [Disregard::Disabled]);
    assert_eq!(wake(&out), None);
    assert_eq!(port.step(Duration::ZERO, Input::Woken), NOTHING);
}

/// Verifies: REQ-NET-812, REQ-NET-886. Technique: scenario. Oracle: specification.
/// The whole exchange: a Start, the identity, the server's challenge passed
/// on, the station's response passed back, the Accept's Success passed on
/// and the port opened to the station alone (RFC 4137's pass-through,
/// Figure 12's `SUCCESS2`).
#[test]
fn an_accept_opens_the_port_to_its_station_after_the_exchange() {
    let mut port = operating();
    let attempt = identified(&mut port, Duration::ZERO, SUPPLICANT);
    assert!(!port.authorised(SUPPLICANT), "not before the verdict");

    let out = port.step(
        Duration::ZERO,
        Input::Answered {
            station: SUPPLICANT,
            attempt,
            answer: Answer::Challenge(challenge(7)),
        },
    );
    assert_eq!(sent(&out), [(SUPPLICANT, challenge(7))]);
    let out = port.step(
        Duration::ZERO,
        heard(SUPPLICANT, &response(7, EAP_TLS, &[0x00])),
    );
    let (_, again, identity, eap) = asked(&out).expect("passed back");
    assert_eq!(again, attempt, "one attempt for the whole exchange");
    assert_eq!(identity, b"device");
    assert_eq!(eap, [2, 7, 0, 6, EAP_TLS, 0x00]);

    let out = port.step(
        Duration::ZERO,
        Input::Answered {
            station: SUPPLICANT,
            attempt,
            answer: Answer::Accept {
                eap: Some(outcome(Code::Success, 7)),
                lifetime: Lifetime::Configured,
            },
        },
    );
    assert_eq!(sent(&out), [(SUPPLICANT, outcome(Code::Success, 7))]);
    assert!(out.contains(&Output::Authorised {
        station: SUPPLICANT,
        attempt
    }));
    assert!(port.authorised(SUPPLICANT));
    assert!(!port.authorised(NEIGHBOUR));
    assert_eq!(wake(&out), Some(timers().reauthentication));
}

/// Verifies: REQ-NET-886, REQ-NET-812. Technique: partition. Oracle: specification.
/// Partition over what an Accept carries (RFC 4137 Figure 12's `SUCCESS2`;
/// RFC 3579 section 2.6.3): no EAP packet -- nothing sent; an EAP Failure
/// -- that Failure passed on as it came, uncorrected; octets that are no
/// EAP packet -- nothing sent. In each the port opens, by the answer's
/// type alone.
#[test]
fn an_accept_passes_on_what_it_carried_and_opens_by_its_type() {
    for (carried, passed) in [
        (None, None),
        (
            Some(outcome(Code::Failure, 9)),
            Some(outcome(Code::Failure, 9)),
        ),
        (Some(vec![3, 1, 0]), None),
    ] {
        let mut port = operating();
        let attempt = identified(&mut port, Duration::ZERO, SUPPLICANT);
        let told = format!("{carried:?}");
        let out = port.step(
            Duration::ZERO,
            answering(
                attempt,
                Answer::Accept {
                    eap: carried,
                    lifetime: Lifetime::Configured,
                },
            ),
        );
        assert_eq!(
            sent(&out),
            passed
                .into_iter()
                .map(|packet| (SUPPLICANT, packet))
                .collect::<Vec<_>>(),
            "{told}"
        );
        assert!(
            out.contains(&Output::Authorised {
                station: SUPPLICANT,
                attempt
            }),
            "{told}"
        );
        assert!(port.authorised(SUPPLICANT), "{told}");
    }
}

/// Verifies: REQ-NET-812, REQ-NET-822. Technique: state-transition. Oracle: specification.
/// An answer of an attempt that is no longer the session's opens nothing:
/// a new Start withdrew it (the security invariant of item 3).
#[test]
fn an_answer_to_a_withdrawn_attempt_opens_nothing() {
    let mut port = operating();
    let old = identified(&mut port, Duration::ZERO, SUPPLICANT);
    let out = port.step(Duration::ZERO, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
    assert!(out.contains(&Output::Withdraw {
        station: SUPPLICANT,
        attempt: old
    }));
    let out = port.step(
        Duration::ZERO,
        Input::Answered {
            station: SUPPLICANT,
            attempt: old,
            answer: Answer::Accept {
                eap: None,
                lifetime: Lifetime::Configured,
            },
        },
    );
    assert_eq!(sent(&out), NO_PACKET);
    assert!(!port.authorised(SUPPLICANT));
    let out = port.step(
        Duration::ZERO,
        Input::Answered {
            station: NEIGHBOUR,
            attempt: old,
            answer: Answer::Accept {
                eap: None,
                lifetime: Lifetime::Configured,
            },
        },
    );
    assert_eq!(sent(&out), NO_PACKET, "nor one for a station never heard");
    assert!(!port.authorised(NEIGHBOUR));
}

/// Verifies: REQ-NET-818. Technique: state-transition. Oracle: specification.
/// A Reject sends its Failure, fails the attempt and holds it: a Start is
/// disregarded until the hold ends, when the station is asked again.
#[test]
fn a_reject_is_held_and_the_station_asked_again_after_it() {
    let mut port = operating();
    let attempt = identified(&mut port, Duration::ZERO, SUPPLICANT);
    let out = port.step(
        Duration::ZERO,
        Input::Answered {
            station: SUPPLICANT,
            attempt,
            answer: Answer::Reject {
                eap: Some(outcome(Code::Failure, 1)),
            },
        },
    );
    assert_eq!(sent(&out), [(SUPPLICANT, outcome(Code::Failure, 1))]);
    assert!(out.contains(&Output::Failed {
        station: SUPPLICANT,
        attempt,
        failure: Failure::Rejected
    }));
    assert_eq!(wake(&out), Some(timers().held));
    let out = port.step(Duration::ZERO, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
    assert_eq!(disregarded(&out), [Disregard::Held]);
    let out = port.step(
        Duration::ZERO,
        heard(SUPPLICANT, &response(1, eap::IDENTITY, b"x")),
    );
    assert_eq!(disregarded(&out), [Disregard::Held]);
    let out = port.step(timers().held, Input::Woken);
    let (to, request) = sent(&out).pop().expect("asked again");
    assert_eq!(to, SUPPLICANT);
    assert_eq!(
        eap::Packet::read(&request).expect("reads").kind(),
        Some(eap::IDENTITY)
    );
}

/// Verifies: REQ-NET-886, REQ-NET-818. Technique: partition. Oracle: specification.
/// Partition over what a Reject carries (RFC 4137 Figure 12's `FAILURE2`;
/// RFC 3579 section 2.6.3): no EAP packet -- nothing sent; an EAP Success
/// -- that Success passed on as it came, uncorrected; octets that are no
/// EAP packet -- nothing sent. In each the attempt fails as rejected, the
/// port stays closed by the answer's type alone, and the failure is held.
#[test]
fn a_reject_passes_on_what_it_carried_and_closes_by_its_type() {
    for (carried, passed) in [
        (None, None),
        (
            Some(outcome(Code::Success, 9)),
            Some(outcome(Code::Success, 9)),
        ),
        (Some(vec![4]), None),
    ] {
        let mut port = operating();
        let attempt = identified(&mut port, Duration::ZERO, SUPPLICANT);
        let told = format!("{carried:?}");
        let out = port.step(
            Duration::ZERO,
            answering(attempt, Answer::Reject { eap: carried }),
        );
        assert_eq!(
            sent(&out),
            passed
                .into_iter()
                .map(|packet| (SUPPLICANT, packet))
                .collect::<Vec<_>>(),
            "{told}"
        );
        assert_eq!(
            endings(&out, attempt),
            [Output::Failed {
                station: SUPPLICANT,
                attempt,
                failure: Failure::Rejected
            }],
            "{told}"
        );
        assert!(!port.authorised(SUPPLICANT), "{told}");
        assert_eq!(wake(&out), Some(timers().held), "{told}");
    }
}

/// Verifies: REQ-NET-886, REQ-NET-817. Technique: boundary. Oracle: specification.
/// Boundary of what is passed on, three values: a packet the server's
/// answer carried one octet shorter than a frame carries, as long, and one
/// longer -- the last sent nothing, as no frame carries it.
#[test]
fn an_outcome_passed_on_is_bounded_at_a_frame_s_length() {
    for (length, passed) in [
        (EAP_LONGEST - 1, true),
        (EAP_LONGEST, true),
        (EAP_LONGEST + 1, false),
    ] {
        // A Request, the one code that may be as long: the server's
        // packet passed on whatever its code.
        let said = u16::try_from(length).expect("short");
        let mut carried = vec![Code::Request.octet(), 3];
        carried.extend_from_slice(&said.to_be_bytes());
        carried.resize(length, EAP_TLS);
        let mut port = operating();
        let attempt = identified(&mut port, Duration::ZERO, SUPPLICANT);
        let out = port.step(
            Duration::ZERO,
            answering(
                attempt,
                Answer::Reject {
                    eap: Some(carried.clone()),
                },
            ),
        );
        let expected = if passed {
            vec![(SUPPLICANT, carried)]
        } else {
            Vec::new()
        };
        assert_eq!(sent(&out), expected, "{length} octets");
    }
}

/// Verifies: REQ-NET-817, REQ-NET-886. Technique: partition. Oracle: specification.
/// A challenge that carries no request, or one longer than a frame, fails
/// the attempt; the station is sent nothing, of it or of the
/// authenticator's own (RFC 3579 section 2.6.3: nothing made up to correct
/// a server's answer).
#[test]
fn a_challenge_without_a_request_a_station_may_be_sent_fails() {
    let too_long = {
        let length = u16::try_from(EAP_LONGEST + 1).expect("short");
        let mut request = vec![Code::Request.octet(), 3];
        request.extend_from_slice(&length.to_be_bytes());
        request.resize(EAP_LONGEST + 1, EAP_TLS);
        request
    };
    for answer in [outcome(Code::Success, 3), vec![1, 3, 0], too_long] {
        let mut port = operating();
        let attempt = identified(&mut port, Duration::ZERO, SUPPLICANT);
        let out = port.step(
            Duration::ZERO,
            Input::Answered {
                station: SUPPLICANT,
                attempt,
                answer: Answer::Challenge(answer),
            },
        );
        assert!(out.contains(&Output::Failed {
            station: SUPPLICANT,
            attempt,
            failure: Failure::Malformed
        }));
        assert_eq!(sent(&out), NO_PACKET);
    }
}

/// Verifies: REQ-NET-817. Technique: boundary. Oracle: specification.
/// The longest request a frame carries is passed on.
#[test]
fn a_challenge_as_long_as_a_frame_carries_is_passed_on() {
    let length = u16::try_from(EAP_LONGEST).expect("short");
    let mut request = vec![Code::Request.octet(), 3];
    request.extend_from_slice(&length.to_be_bytes());
    request.resize(EAP_LONGEST, EAP_TLS);
    let mut port = operating();
    let attempt = identified(&mut port, Duration::ZERO, SUPPLICANT);
    let out = port.step(
        Duration::ZERO,
        Input::Answered {
            station: SUPPLICANT,
            attempt,
            answer: Answer::Challenge(request.clone()),
        },
    );
    assert_eq!(sent(&out), [(SUPPLICANT, request)]);
}

/// Verifies: REQ-NET-816, REQ-NET-828, REQ-NET-822, REQ-NET-886. Technique: state-transition. Oracle: specification.
/// The server lost during a first authentication: said at once, or
/// silent past `serverTimeout`, the attempt fails -- that failure its one
/// ending -- and is held, the port stays closed, and the station is sent
/// nothing (RFC 4137 Figure 12's `TIMEOUT_FAILURE2`; RFC 3579 section 2.1:
/// no Failure made up as the result of a timeout).
#[test]
fn a_server_lost_fails_a_first_authentication() {
    let mut port = operating();
    let attempt = identified(&mut port, Duration::ZERO, SUPPLICANT);
    let out = port.step(
        Duration::ZERO,
        Input::Answered {
            station: SUPPLICANT,
            attempt,
            answer: Answer::Unreachable,
        },
    );
    assert!(out.contains(&Output::Failed {
        station: SUPPLICANT,
        attempt,
        failure: Failure::Unreachable
    }));
    assert_eq!(sent(&out), NO_PACKET, "no Failure made up");
    assert!(!port.authorised(SUPPLICANT));

    let mut port = operating();
    let attempt = identified(&mut port, Duration::ZERO, SUPPLICANT);
    assert!(
        port.step(
            timers().server.saturating_sub(timers().retransmission),
            Input::Woken
        )
        .iter()
        .all(|output| matches!(output, Output::Wake(_))),
        "nothing before the server's time"
    );
    let out = port.step(timers().server, Input::Woken);
    assert_eq!(
        endings(&out, attempt),
        [Output::Failed {
            station: SUPPLICANT,
            attempt,
            failure: Failure::Unreachable
        }],
        "ended once, by its failure"
    );
    assert_eq!(sent(&out), NO_PACKET, "no Failure made up");
    assert_eq!(wake(&out), Some(timers().server + timers().held), "held");
    assert!(!port.authorised(SUPPLICANT));
}

/// Verifies: REQ-NET-816. Technique: scenario. Oracle: specification.
/// Reauthentication after `reAuthPeriod`, the port open meanwhile; the
/// server lost keeps the station admitted and asks again after the hold
/// (research section 3.2); its Reject at last closes the port.
#[test]
fn a_reauthentication_keeps_an_admitted_station_while_the_server_is_lost() {
    let mut port = operating();
    admitted(&mut port, Duration::ZERO, SUPPLICANT, Lifetime::Configured);
    let due = timers().reauthentication;
    let out = port.step(due, Input::Woken);
    let (to, request) = sent(&out).pop().expect("asked again");
    assert_eq!(to, SUPPLICANT);
    assert!(port.authorised(SUPPLICANT), "open while it reauthenticates");
    let out = port.step(
        due,
        heard(SUPPLICANT, &response(request[1], eap::IDENTITY, b"device")),
    );
    let (_, attempt, _, _) = asked(&out).expect("asked");

    let out = port.step(due + timers().server, Input::Woken);
    assert!(out.contains(&Output::Kept {
        station: SUPPLICANT
    }));
    assert!(port.authorised(SUPPLICANT));
    assert!(
        !out.iter()
            .any(|output| matches!(output, Output::Unauthorised { .. }))
    );
    assert_eq!(wake(&out), Some(due + timers().server + timers().held));

    let later = due + timers().server + timers().held;
    let out = port.step(later, Input::Woken);
    let (_, request) = sent(&out).pop().expect("asked again after the hold");
    let out = port.step(
        later,
        heard(SUPPLICANT, &response(request[1], eap::IDENTITY, b"device")),
    );
    let (_, retried, _, _) = asked(&out).expect("asked");
    assert_ne!(retried, attempt);
    let out = port.step(
        later,
        Input::Answered {
            station: SUPPLICANT,
            attempt: retried,
            answer: Answer::Reject { eap: None },
        },
    );
    assert!(out.contains(&Output::Unauthorised {
        station: SUPPLICANT,
        closure: Closure::Failed(Failure::Rejected)
    }));
    assert!(!port.authorised(SUPPLICANT));
}

/// Verifies: REQ-NET-815, REQ-NET-820. Technique: state-transition. Oracle: specification.
/// A Session-Timeout with RADIUS-Request reauthenticates after it, raised
/// to the least lifetime; one without it ends the session (RFC 3580).
#[test]
fn a_session_timeout_reauthenticates_or_ends_the_session() {
    let least = timers().least_lifetime;
    let mut port = operating();
    let out = {
        let attempt = identified(&mut port, Duration::ZERO, SUPPLICANT);
        port.step(
            Duration::ZERO,
            Input::Answered {
                station: SUPPLICANT,
                attempt,
                answer: Answer::Accept {
                    eap: None,
                    lifetime: Lifetime::Reauthenticate(least / 2),
                },
            },
        )
    };
    assert_eq!(wake(&out), Some(least), "raised to the least lifetime");
    let longer = least * 3;
    let mut port = operating();
    let attempt = identified(&mut port, Duration::ZERO, SUPPLICANT);
    let out = port.step(
        Duration::ZERO,
        Input::Answered {
            station: SUPPLICANT,
            attempt,
            answer: Answer::Accept {
                eap: None,
                lifetime: Lifetime::Reauthenticate(longer),
            },
        },
    );
    assert_eq!(wake(&out), Some(longer));

    let mut port = operating();
    admitted(&mut port, Duration::ZERO, SUPPLICANT, Lifetime::End(longer));
    let out = port.step(longer, Input::Woken);
    assert!(out.contains(&Output::Unauthorised {
        station: SUPPLICANT,
        closure: Closure::Expired
    }));
    assert!(
        sent(&out).iter().all(|(to, _)| *to == PAE_GROUP),
        "the station is not asked"
    );
    assert_eq!(port.stations(), 0);
}

/// Verifies: REQ-NET-815, REQ-NET-822. Technique: state-transition. Oracle: specification.
/// The link lost is every station's logoff: the port closes to each, and
/// an attempt awaiting the server is withdrawn.
#[test]
fn the_link_lost_closes_the_port_to_every_station() {
    let mut port = operating();
    admitted(&mut port, Duration::ZERO, SUPPLICANT, Lifetime::Configured);
    let pending = identified(&mut port, Duration::ZERO, NEIGHBOUR);
    let out = port.step(Duration::ZERO, Input::Disabled);
    assert!(out.contains(&Output::Unauthorised {
        station: SUPPLICANT,
        closure: Closure::LinkDown
    }));
    assert!(out.contains(&Output::Withdraw {
        station: NEIGHBOUR,
        attempt: pending
    }));
    assert!(!out.iter().any(|output| matches!(
        output,
        Output::Unauthorised {
            station: NEIGHBOUR,
            ..
        }
    )));
    assert_eq!(wake(&out), None);
    assert!(!port.authorised(SUPPLICANT));
    assert_eq!(port.stations(), 0);
    let out = port.step(Duration::ZERO, Input::Enabled);
    assert_eq!(sent(&out)[0].0, PAE_GROUP, "the link back, the group asked");
}

/// Verifies: REQ-NET-815. Technique: state-transition. Oracle: specification.
/// A Logoff closes the port and forgets the session; one from a station
/// never heard is disregarded.
#[test]
fn a_logoff_closes_the_port_to_its_station() {
    let mut port = operating();
    admitted(&mut port, Duration::ZERO, SUPPLICANT, Lifetime::Configured);
    let out = port.step(Duration::ZERO, heard(SUPPLICANT, &pdu(Kind::Logoff, &[])));
    assert!(out.contains(&Output::Unauthorised {
        station: SUPPLICANT,
        closure: Closure::Logoff
    }));
    assert_eq!(port.stations(), 0);
    let out = port.step(Duration::ZERO, heard(NEIGHBOUR, &pdu(Kind::Logoff, &[])));
    assert_eq!(disregarded(&out), [Disregard::Unknown]);
}

/// Verifies: REQ-NET-822. Technique: partition. Oracle: specification.
/// Partition over the ways an attempt the server was asked of ends while
/// its station is sent the server's challenge: a Logoff, a Start, the link
/// lost, a Disconnect and a newcomer taking its place each withdraw it
/// once; the station's silence fails it once, and withdraws nothing.
#[test]
fn an_attempt_asked_of_the_server_ends_once_whichever_way_it_ends() {
    let logoff = pdu(Kind::Logoff, &[]);
    let start = pdu(Kind::Start, &[]);
    for way in [
        heard(SUPPLICANT, &logoff),
        heard(SUPPLICANT, &start),
        Input::Disabled,
        Input::Disconnect(SUPPLICANT),
        heard(NEIGHBOUR, &start),
    ] {
        let mut port = Port::new(Configuration {
            most_stations: 1,
            ..Configuration::default()
        });
        port.step(Duration::ZERO, Input::Enabled);
        let attempt = challenged(&mut port, Duration::ZERO, SUPPLICANT);
        let told = format!("{way:?}");
        let out = port.step(Duration::ZERO, way);
        assert_eq!(
            endings(&out, attempt),
            [Output::Withdraw {
                station: SUPPLICANT,
                attempt
            }],
            "{told}"
        );
    }

    let mut port = operating();
    let attempt = challenged(&mut port, Duration::ZERO, SUPPLICANT);
    let mut now = Duration::ZERO;
    let mut wait = timers().retransmission;
    let mut ended = Vec::new();
    for _ in 0..=timers().retransmissions {
        now += wait;
        ended.extend(endings(&port.step(now, Input::Woken), attempt));
        wait *= 2;
    }
    assert_eq!(
        ended,
        [Output::Failed {
            station: SUPPLICANT,
            attempt,
            failure: Failure::Silent
        }]
    );
}

/// Verifies: REQ-NET-818. Technique: state-transition. Oracle: specification.
/// A held station's Logoff cuts nothing short: the hold stands, a Start
/// after it is still disregarded, and the station is asked when the hold
/// ends, not before.
#[test]
fn a_logoff_does_not_cut_a_hold_short() {
    let mut port = operating();
    let attempt = identified(&mut port, Duration::ZERO, SUPPLICANT);
    port.step(
        Duration::ZERO,
        Input::Answered {
            station: SUPPLICANT,
            attempt,
            answer: Answer::Reject { eap: None },
        },
    );
    let out = port.step(Duration::ZERO, heard(SUPPLICANT, &pdu(Kind::Logoff, &[])));
    assert_eq!(disregarded(&out), [Disregard::Held]);
    assert_eq!(port.stations(), 1, "the hold kept");
    let out = port.step(Duration::ZERO, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
    assert_eq!(disregarded(&out), [Disregard::Held]);
    assert_eq!(sent(&out), NO_PACKET);
    assert_eq!(wake(&out), Some(timers().held));
}

/// Verifies: REQ-NET-815, REQ-NET-820. Technique: state-transition. Oracle: specification.
/// A Session-Timeout that ends the session ends it at its time, whatever
/// reauthentication is under way: one the station began, whose server
/// has yet to answer, is withdrawn; one the server could not answer keeps
/// the station no longer (RFC 3580's Session-Timeout: the most service).
#[test]
fn a_session_timeout_ends_the_session_whatever_reauthentication_is_under_way() {
    let end = timers().server / 2;
    let mut port = operating();
    admitted(&mut port, Duration::ZERO, SUPPLICANT, Lifetime::End(end));
    let out = port.step(Duration::ZERO, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
    let identifier = sent(&out).pop().expect("asked").1[1];
    let out = port.step(
        Duration::ZERO,
        heard(SUPPLICANT, &response(identifier, eap::IDENTITY, b"device")),
    );
    let (_, attempt, _, _) = asked(&out).expect("asked");
    assert_eq!(wake(&out), Some(end), "its end before the server's time");
    let out = port.step(end, Input::Woken);
    assert_eq!(
        endings(&out, attempt),
        [Output::Withdraw {
            station: SUPPLICANT,
            attempt
        }]
    );
    assert!(out.contains(&Output::Unauthorised {
        station: SUPPLICANT,
        closure: Closure::Expired
    }));
    assert_eq!(port.stations(), 0);

    let mut port = operating();
    admitted(&mut port, Duration::ZERO, SUPPLICANT, Lifetime::End(end));
    let out = port.step(Duration::ZERO, Input::Reauthenticate(SUPPLICANT));
    let identifier = sent(&out).pop().expect("asked").1[1];
    let out = port.step(
        Duration::ZERO,
        heard(SUPPLICANT, &response(identifier, eap::IDENTITY, b"device")),
    );
    let (_, attempt, _, _) = asked(&out).expect("asked");
    let out = port.step(
        Duration::ZERO,
        Input::Answered {
            station: SUPPLICANT,
            attempt,
            answer: Answer::Unreachable,
        },
    );
    assert!(out.contains(&Output::Kept {
        station: SUPPLICANT
    }));
    assert_eq!(wake(&out), Some(end), "its end before the hold's");
    let out = port.step(end, Input::Woken);
    assert!(out.contains(&Output::Unauthorised {
        station: SUPPLICANT,
        closure: Closure::Expired
    }));
    assert!(!port.authorised(SUPPLICANT));
}

/// Verifies: REQ-NET-820. Technique: boundary. Oracle: specification.
/// Boundary of a Session-Timeout that ends the session, three values
/// around the least lifetime: each kept as given, none raised; and one
/// longer than the reauthentication period reauthenticated meanwhile, the
/// port open.
#[test]
fn a_session_timeout_that_ends_the_session_is_kept_as_given() {
    let least = timers().least_lifetime;
    let second = timers().retransmission;
    for given in [least.saturating_sub(second), least, least + second] {
        let mut port = operating();
        let out = accepted(&mut port, Duration::ZERO, SUPPLICANT, Lifetime::End(given));
        assert_eq!(wake(&out), Some(given));
    }
    let longer = timers().reauthentication * 2;
    let mut port = operating();
    let out = accepted(&mut port, Duration::ZERO, SUPPLICANT, Lifetime::End(longer));
    assert_eq!(wake(&out), Some(timers().reauthentication));
    let out = port.step(timers().reauthentication, Input::Woken);
    assert_eq!(sent(&out).pop().expect("asked again").0, SUPPLICANT);
    assert!(port.authorised(SUPPLICANT));
}

/// Verifies: REQ-NET-815, REQ-NET-821. Technique: state-transition. Oracle: specification.
/// A Disconnect closes the port to the station and asks it at once; a
/// Disconnect of a station the port holds no session of changes nothing.
#[test]
fn a_disconnect_closes_the_port_and_asks_the_station_at_once() {
    let mut port = operating();
    admitted(&mut port, Duration::ZERO, SUPPLICANT, Lifetime::Configured);
    let out = port.step(Duration::ZERO, Input::Disconnect(SUPPLICANT));
    assert!(out.contains(&Output::Unauthorised {
        station: SUPPLICANT,
        closure: Closure::Disconnected
    }));
    let (to, request) = sent(&out).pop().expect("asked at once");
    assert_eq!(to, SUPPLICANT);
    assert_eq!(
        eap::Packet::read(&request).expect("reads").kind(),
        Some(eap::IDENTITY)
    );
    assert!(!port.authorised(SUPPLICANT));
    let out = port.step(Duration::ZERO, Input::Disconnect(NEIGHBOUR));
    assert_eq!(sent(&out), NO_PACKET);
    assert!(
        !out.iter()
            .any(|output| matches!(output, Output::Unauthorised { .. }))
    );
}

/// Verifies: REQ-NET-821. Technique: state-transition. Oracle: specification.
/// A Change-of-Authorization asking a reauthentication asks the station, the port open; one
/// for a station not admitted changes nothing.
#[test]
fn a_reauthentication_asked_by_the_server_keeps_the_port_open() {
    let mut port = operating();
    admitted(&mut port, Duration::ZERO, SUPPLICANT, Lifetime::Configured);
    let out = port.step(Duration::ZERO, Input::Reauthenticate(SUPPLICANT));
    assert_eq!(sent(&out).pop().expect("asked").0, SUPPLICANT);
    assert!(port.authorised(SUPPLICANT));
    assert_eq!(
        sent(&port.step(Duration::ZERO, Input::Reauthenticate(NEIGHBOUR))),
        NO_PACKET
    );
}

/// Verifies: REQ-NET-820. Technique: state-transition. Oracle: specification.
/// An EAPOL-Start from an admitted station reauthenticates it, the port
/// open meanwhile.
#[test]
fn a_start_from_an_admitted_station_reauthenticates_it() {
    let mut port = operating();
    admitted(&mut port, Duration::ZERO, SUPPLICANT, Lifetime::Configured);
    let out = port.step(Duration::ZERO, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
    assert_eq!(sent(&out).pop().expect("asked").0, SUPPLICANT);
    assert!(port.authorised(SUPPLICANT));
    let out = port.step(
        Duration::ZERO,
        heard(SUPPLICANT, &response(9, EAP_TLS, &[])),
    );
    assert_eq!(
        disregarded(&out),
        [Disregard::Unexpected],
        "a wrong identifier"
    );
}

/// `station`'s EAPOL-Start at `now`, answered by its identity where the
/// port asks for it: whether a new attempt began, and the outputs of both.
fn started_and_identified(port: &mut Port, now: Duration, station: Station) -> (bool, Vec<Output>) {
    let mut out = port.step(now, heard(station, &pdu(Kind::Start, &[])));
    let Some((_, request)) = sent(&out).pop() else {
        return (false, out);
    };
    out.extend(port.step(
        now,
        heard(station, &response(request[1], eap::IDENTITY, b"device")),
    ));
    (true, out)
}

/// The requests to the server among `outputs`.
fn requests(outputs: &[Output]) -> usize {
    outputs
        .iter()
        .filter(|output| matches!(output, Output::Ask { .. }))
        .count()
}

/// How the port closed to `station` in `outputs`, if it did.
fn closing(outputs: &[Output], station: Station) -> Option<Closure> {
    outputs.iter().find_map(|output| match output {
        Output::Unauthorised {
            station: whose,
            closure,
        } if *whose == station => Some(*closure),
        _ => None,
    })
}

/// Whether `outputs` fail an attempt as restarted.
fn restarted(outputs: &[Output]) -> bool {
    outputs.iter().any(|output| {
        matches!(
            output,
            Output::Failed {
                failure: Failure::Restarted,
                ..
            }
        )
    })
}

/// Verifies: REQ-NET-885. Technique: boundary. Oracle: specification.
/// Boundary of EAPOL-Start for a station not admitted, three
/// configurations of `retryMax` (one, two and three): each Start up to
/// `retryMax` begins an attempt -- the station asked, its identity passed
/// to the server, the attempt before withdrawn --, and the Start after it
/// (`retryMax` + 1) ends the authentication unauthenticated: failed as
/// restarted, the station sent nothing, the hold begun, and a further
/// Start disregarded as held (IEEE 802.1X-2020 clause 8.9, Figure 8-7:
/// `retryCount` counted at each entry to AUTHENTICATING). So the Starts of
/// one authentication ask the server `retryMax` times, counted over every
/// step, the Start past the bound and the held one among them.
#[test]
fn eapol_start_ends_the_authentication_after_retry_max_attempts() {
    for most_attempts in 1..=3 {
        let mut port = Port::new(Configuration {
            most_attempts,
            ..Configuration::default()
        });
        port.step(Duration::ZERO, Input::Enabled);
        let mut asked_of_server = 0;
        let mut last = None;
        for start in 1..=most_attempts {
            let (begun, out) = started_and_identified(&mut port, Duration::ZERO, SUPPLICANT);
            assert!(begun, "Start {start} of {most_attempts}");
            asked_of_server += requests(&out);
            let (_, attempt, _, _) = asked(&out).expect("the server asked");
            if let Some(before) = last {
                assert!(
                    out.contains(&Output::Withdraw {
                        station: SUPPLICANT,
                        attempt: before
                    }),
                    "Start {start} of {most_attempts}"
                );
            }
            last = Some(attempt);
        }
        let out = port.step(Duration::ZERO, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
        asked_of_server += requests(&out);
        let attempt = last.expect("an attempt");
        assert_eq!(
            endings(&out, attempt),
            [Output::Failed {
                station: SUPPLICANT,
                attempt,
                failure: Failure::Restarted
            }],
            "the Start past {most_attempts}"
        );
        assert_eq!(sent(&out), NO_PACKET, "no Failure made up");
        assert_eq!(wake(&out), Some(timers().held), "held");
        let out = port.step(Duration::ZERO, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
        asked_of_server += requests(&out);
        assert_eq!(disregarded(&out), [Disregard::Held]);
        assert_eq!(
            asked_of_server,
            usize::try_from(most_attempts).expect("a small count"),
            "the server asked once per attempt, none past the bound"
        );
    }
}

/// Verifies: REQ-NET-885, REQ-NET-815. Technique: state-transition. Oracle: specification.
/// The count is one authentication's alone: a station not admitted fails
/// at the Start past `retryMax` attempts, and the hold's end begins a new
/// authentication counted from one; an Accept ends the authentication and
/// its count with it.
#[test]
fn starts_are_counted_within_one_authentication() {
    let most = Configuration::default().most_attempts;
    let mut port = operating();
    for _ in 0..most {
        let (begun, _) = started_and_identified(&mut port, Duration::ZERO, SUPPLICANT);
        assert!(begun);
    }
    let out = port.step(Duration::ZERO, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
    assert!(restarted(&out));

    // The hold's end begins a new authentication, counted from one: its
    // Starts begin the attempts it has left, and the one after them ends
    // it again.
    let out = port.step(timers().held, Input::Woken);
    assert_eq!(sent(&out).pop().expect("asked again").0, SUPPLICANT);
    for _ in 1..most {
        let (begun, _) = started_and_identified(&mut port, timers().held, SUPPLICANT);
        assert!(begun, "within the new authentication's count");
    }
    let out = port.step(timers().held, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
    assert!(restarted(&out));

    // An Accept ends the authentication, and its count with it.
    let mut port = operating();
    let (_, out) = started_and_identified(&mut port, Duration::ZERO, SUPPLICANT);
    assert!(asked(&out).is_some());
    let (_, out) = started_and_identified(&mut port, Duration::ZERO, SUPPLICANT);
    let (_, attempt, _, _) = asked(&out).expect("the server asked");
    port.step(
        Duration::ZERO,
        answering(
            attempt,
            Answer::Accept {
                eap: None,
                lifetime: Lifetime::Configured,
            },
        ),
    );
    let (begun, _) = started_and_identified(&mut port, Duration::ZERO, SUPPLICANT);
    assert!(begun, "a reauthentication counted from one");
    assert!(port.authorised(SUPPLICANT));
}

/// Verifies: REQ-NET-885, REQ-NET-815. Technique: scenario. Oracle: specification.
/// Scenario of a neighbour forging an admitted station's EAPOL-Starts,
/// three each hold, over five holds within the station's configured
/// lifetime: each time the Starts end the reauthentication past `retryMax`
/// attempts, it fails as restarted, the port stays open and nothing is
/// sent; the Starts after it are disregarded as quiet; after the hold a
/// reauthentication begins, the port open. The station itself then
/// answers one and stays admitted: the forger kept it out of nothing
/// within its lifetime (a departure from IEEE 802.1X-2020 Figure 8-7);
/// from its end see decision 0433's note of 2027-01-01, limit one, and
/// `forged_starts_from_a_lifetime_s_end_keep_a_station_out_while_repeated`.
#[test]
fn forged_starts_keep_no_admitted_station_out_within_its_lifetime() {
    let mut port = operating();
    admitted(&mut port, Duration::ZERO, SUPPLICANT, Lifetime::Configured);
    let mut now = Duration::ZERO;
    let mut request = Vec::new();
    for round in 0..5 {
        let mut round_out = Vec::new();
        for _ in 0..3 {
            let out = port.step(now, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
            assert!(port.authorised(SUPPLICANT), "round {round}");
            round_out.extend(out);
        }
        assert!(restarted(&round_out), "round {round}");
        assert_eq!(closing(&round_out, SUPPLICANT), None, "round {round}");
        let out = port.step(now, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
        assert_eq!(disregarded(&out), [Disregard::Quiet], "round {round}");
        assert_eq!(sent(&out), NO_PACKET, "round {round}");
        assert_eq!(requests(&out), 0, "round {round}");
        let at = wake(&out).expect("a reauthentication due");
        assert_eq!(at, now + timers().held, "round {round}");
        now = at;
        let out = port.step(now, Input::Woken);
        let (to, asking) = sent(&out).pop().expect("the station asked again");
        assert_eq!(to, SUPPLICANT, "round {round}");
        request = asking;
        assert!(port.authorised(SUPPLICANT), "round {round}");
    }
    let out = port.step(
        now,
        heard(SUPPLICANT, &response(request[1], eap::IDENTITY, b"device")),
    );
    let (_, attempt, _, _) = asked(&out).expect("the server asked");
    let out = port.step(
        now,
        answering(
            attempt,
            Answer::Accept {
                eap: None,
                lifetime: Lifetime::Configured,
            },
        ),
    );
    assert!(out.contains(&Output::Authorised {
        station: SUPPLICANT,
        attempt
    }));
    assert!(port.authorised(SUPPLICANT));
}

/// Verifies: REQ-NET-885, REQ-NET-819. Technique: boundary. Oracle: specification.
/// Boundary of the lifetime under forged EAPOL-Starts, three each hold:
/// the quiet a reauthentication ended in never reaches past the lifetime
/// the last Accept gave, and the station, open until then, is out at it --
/// by the Starts where the configured period or a Session-Timeout to
/// reauthenticate at gave it, by its end where a Session-Timeout ends the
/// session. The Session-Timeouts are two and a half holds and ten and a
/// half, so that the last quiet is cut short by the lifetime's end.
#[test]
fn forged_starts_never_lengthen_a_lifetime() {
    let held = timers().held;
    let cases = [
        (
            Lifetime::Configured,
            timers().reauthentication,
            Closure::Failed(Failure::Restarted),
        ),
        (
            Lifetime::Reauthenticate(held * 5 / 2),
            held * 5 / 2,
            Closure::Failed(Failure::Restarted),
        ),
        (
            Lifetime::End(held * 21 / 2),
            held * 21 / 2,
            Closure::Expired,
        ),
    ];
    for (lifetime, lapses, expected) in cases {
        let told = format!("{lifetime:?}");
        let mut port = operating();
        admitted(&mut port, Duration::ZERO, SUPPLICANT, lifetime);
        let mut now = Duration::ZERO;
        // A hold's worth of time passes each round: the lifetime's end
        // comes within its rounds and two more.
        let rounds = lapses.as_secs() / timers().held.as_secs() + 2;
        let mut closed = None;
        'forged: for _ in 0..rounds {
            let mut last = Vec::new();
            for _ in 0..3 {
                last = port.step(now, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
                if let Some(closure) = closing(&last, SUPPLICANT) {
                    closed = Some((now, closure));
                    break 'forged;
                }
                assert!(port.authorised(SUPPLICANT), "{told} at {now:?}");
            }
            let due = wake(&last).expect("a reauthentication due");
            assert!(due <= lapses, "{told}: quiet past the lifetime");
            now = due;
            let out = port.step(now, Input::Woken);
            if let Some(closure) = closing(&out, SUPPLICANT) {
                closed = Some((now, closure));
                break;
            }
        }
        assert_eq!(closed, Some((lapses, expected)), "{told}");
        assert!(!port.authorised(SUPPLICANT), "{told}");
    }
}

/// Verifies: REQ-NET-885, REQ-NET-818. Technique: state-transition. Oracle: specification.
/// A Reject ends an admitted station's session at once, in a
/// reauthentication begun after forged Starts as in any: the port closed
/// as rejected and the failure held.
#[test]
fn a_reject_after_forged_starts_ends_the_session_at_once() {
    let mut port = operating();
    admitted(&mut port, Duration::ZERO, SUPPLICANT, Lifetime::Configured);
    for _ in 0..3 {
        port.step(Duration::ZERO, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
    }
    assert!(port.authorised(SUPPLICANT));
    let out = port.step(timers().held, Input::Woken);
    let (_, request) = sent(&out).pop().expect("the station asked again");
    let out = port.step(
        timers().held,
        heard(SUPPLICANT, &response(request[1], eap::IDENTITY, b"device")),
    );
    let (_, attempt, _, _) = asked(&out).expect("the server asked");
    let out = port.step(
        timers().held,
        answering(attempt, Answer::Reject { eap: None }),
    );
    assert_eq!(
        closing(&out, SUPPLICANT),
        Some(Closure::Failed(Failure::Rejected))
    );
    assert!(!port.authorised(SUPPLICANT));
    let out = port.step(timers().held, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
    assert_eq!(disregarded(&out), [Disregard::Held]);
}

/// Verifies: REQ-NET-885, REQ-NET-818. Technique: scenario. Oracle: specification.
/// Scenario of the limit decision 0433's note of 2027-01-01 records,
/// open, to be confirmed by the owner: from an admitted station's lifetime's end
/// on, a neighbour forging its EAPOL-Starts on a shared segment ends the
/// reauthentication due then -- the port closed, the failure held -- and,
/// after each hold, the station's next authentication again, so the
/// station is out for as long as the Starts are repeated (three holds
/// here); its own Start during a hold is disregarded as held.
#[test]
fn forged_starts_from_a_lifetime_s_end_keep_a_station_out_while_repeated() {
    let mut port = operating();
    let lifetime = timers().least_lifetime;
    admitted(
        &mut port,
        Duration::ZERO,
        SUPPLICANT,
        Lifetime::Reauthenticate(lifetime),
    );
    let mut now = lifetime;
    let out = port.step(now, Input::Woken);
    let (to, _) = sent(&out)
        .pop()
        .expect("reauthenticated at the lifetime's end");
    assert_eq!(to, SUPPLICANT);
    let mut forged = Vec::new();
    for _ in 0..2 {
        forged.extend(port.step(now, heard(SUPPLICANT, &pdu(Kind::Start, &[]))));
    }
    assert_eq!(
        closing(&forged, SUPPLICANT),
        Some(Closure::Failed(Failure::Restarted))
    );
    for round in 0..3 {
        assert!(!port.authorised(SUPPLICANT), "round {round}");
        let out = port.step(now, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
        assert_eq!(disregarded(&out), [Disregard::Held], "round {round}");
        now += timers().held;
        let out = port.step(now, Input::Woken);
        let (to, _) = sent(&out).pop().expect("asked after the hold");
        assert_eq!(to, SUPPLICANT, "round {round}");
        let mut forged = Vec::new();
        for _ in 0..2 {
            forged.extend(port.step(now, heard(SUPPLICANT, &pdu(Kind::Start, &[]))));
        }
        assert!(restarted(&forged), "round {round}");
        assert!(!port.authorised(SUPPLICANT), "round {round}");
    }
}

/// Verifies: REQ-NET-885, REQ-NET-821. Technique: scenario. Oracle: specification.
/// Scenario of the second limit decision 0433's note of 2027-01-01
/// records: a station answering a reauthentication the server asked sends
/// a Start of its own, which withdraws the attempt the server was asked,
/// so that attempt's Reject answers none and the port stays open; its
/// next Start, past `retryMax`, leaves the session quiet, the port still
/// open. A Disconnect closes it at once.
#[test]
fn a_station_s_own_starts_defer_a_reauthentication_the_server_asked_but_not_a_disconnect() {
    let mut port = operating();
    admitted(&mut port, Duration::ZERO, SUPPLICANT, Lifetime::Configured);
    let out = port.step(Duration::ZERO, Input::Reauthenticate(SUPPLICANT));
    let (_, request) = sent(&out).pop().expect("the station asked again");
    let out = port.step(
        Duration::ZERO,
        heard(SUPPLICANT, &response(request[1], eap::IDENTITY, b"device")),
    );
    let (_, asked_first, _, _) = asked(&out).expect("the server asked");
    let (begun, out) = started_and_identified(&mut port, Duration::ZERO, SUPPLICANT);
    assert!(begun);
    assert!(out.contains(&Output::Withdraw {
        station: SUPPLICANT,
        attempt: asked_first
    }));
    let out = port.step(
        Duration::ZERO,
        answering(asked_first, Answer::Reject { eap: None }),
    );
    assert_eq!(
        closing(&out, SUPPLICANT),
        None,
        "a withdrawn attempt's Reject"
    );
    assert!(port.authorised(SUPPLICANT));
    let out = port.step(Duration::ZERO, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
    assert!(restarted(&out));
    assert!(port.authorised(SUPPLICANT), "quiet, the port open");
    let out = port.step(Duration::ZERO, Input::Disconnect(SUPPLICANT));
    assert_eq!(closing(&out, SUPPLICANT), Some(Closure::Disconnected));
    assert!(!port.authorised(SUPPLICANT));
}

/// Verifies: REQ-NET-885, REQ-NET-815. Technique: boundary. Oracle: specification.
/// Boundary of an EAPOL-Logoff in an authentication, at one attempt below
/// `retryMax` and at it: below, the session ends and its count with it
/// (Figure 8-7's UNAUTHENTICATED clears `retryCount`); at it, a station
/// not admitted fails as restarted and is held, the station sent nothing
/// (UNAUTHENTICATED sets `failed` where `retryCount` reached `retryMax`),
/// while an admitted one within its lifetime is logged off as by any
/// Logoff, unheld (decision 0433's note of 2027-01-01).
#[test]
fn a_logoff_at_the_most_attempts_holds_only_a_station_not_admitted() {
    let most = Configuration::default().most_attempts;
    for (starts, at_bound) in [(most - 1, false), (most, true)] {
        for admitted_first in [false, true] {
            let told = format!("{starts} Starts, admitted first: {admitted_first}");
            let fails = at_bound && !admitted_first;
            let mut port = operating();
            if admitted_first {
                admitted(&mut port, Duration::ZERO, SUPPLICANT, Lifetime::Configured);
            }
            for _ in 0..starts {
                started_and_identified(&mut port, Duration::ZERO, SUPPLICANT);
            }
            let out = port.step(Duration::ZERO, heard(SUPPLICANT, &pdu(Kind::Logoff, &[])));
            assert_eq!(sent(&out), NO_PACKET, "{told}");
            assert!(!port.authorised(SUPPLICANT), "{told}");
            assert_eq!(restarted(&out), fails, "{told}");
            assert_eq!(port.stations(), usize::from(fails), "{told}");
            if admitted_first {
                assert_eq!(closing(&out, SUPPLICANT), Some(Closure::Logoff), "{told}");
            }
        }
    }
}

/// Verifies: REQ-NET-814, REQ-NET-886. Technique: boundary. Oracle: specification.
/// Boundary of retransmission: one second, doubling, four times; the
/// fifth wait unanswered, the station is silent and, never admitted,
/// forgotten, sent nothing more (RFC 4137 Figure 12: `RETRANSMIT2` past
/// `MaxRetrans` to `TIMEOUT_FAILURE2`).
#[test]
fn a_silent_station_is_asked_four_times_more_then_forgotten() {
    let mut port = operating();
    let out = port.step(Duration::ZERO, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
    let first = sent(&out).pop().expect("asked").1;
    let mut now = Duration::ZERO;
    let mut wait = timers().retransmission;
    for _ in 0..timers().retransmissions {
        now += wait;
        let out = port.step(now, Input::Woken);
        assert_eq!(
            sent(&out),
            [(SUPPLICANT, first.clone())],
            "the same request"
        );
        wait *= 2;
    }
    now += wait;
    assert_eq!(
        now,
        timers().retransmission * 31,
        "the last wait ends 31 seconds after the first request"
    );
    let out = port.step(now, Input::Woken);
    assert!(out.iter().any(|output| matches!(
        output,
        Output::Failed {
            failure: Failure::Silent,
            ..
        }
    )));
    assert_eq!(sent(&out), NO_PACKET, "no Failure made up");
    assert_eq!(port.stations(), 0);
}

/// Verifies: REQ-NET-814, REQ-NET-815. Technique: state-transition. Oracle: specification.
/// A station admitted that falls silent in its reauthentication: the port
/// closes to it, and it is held, not forgotten.
#[test]
fn a_silent_reauthentication_closes_the_port() {
    let mut port = operating();
    admitted(&mut port, Duration::ZERO, SUPPLICANT, Lifetime::Configured);
    let mut now = timers().reauthentication;
    port.step(now, Input::Woken);
    let mut wait = timers().retransmission;
    for _ in 0..=timers().retransmissions {
        now += wait;
        let out = port.step(now, Input::Woken);
        if out
            .iter()
            .any(|output| matches!(output, Output::Unauthorised { .. }))
        {
            assert!(out.contains(&Output::Unauthorised {
                station: SUPPLICANT,
                closure: Closure::Failed(Failure::Silent)
            }));
        }
        wait *= 2;
    }
    assert!(!port.authorised(SUPPLICANT));
    assert_eq!(port.stations(), 1);
}

/// Verifies: REQ-NET-817, REQ-NET-886. Technique: partition. Oracle: specification.
/// Partition over identities: one a User-Name holds is passed on as
/// given; an empty one and one longer than a User-Name holds fail the
/// attempt, the server is asked nothing and the station is sent nothing.
#[test]
fn an_identity_longer_than_a_user_name_holds_fails() {
    let longest = vec![b'a'; IDENTITY_LONGEST];
    let mut port = operating();
    let out = port.step(Duration::ZERO, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
    let identifier = sent(&out).pop().expect("asked").1[1];
    let out = port.step(
        Duration::ZERO,
        heard(SUPPLICANT, &response(identifier, eap::IDENTITY, &longest)),
    );
    assert_eq!(asked(&out).expect("asked").2, longest);

    for identity in [Vec::new(), vec![b'a'; IDENTITY_LONGEST + 1]] {
        let mut port = operating();
        let out = port.step(Duration::ZERO, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
        let identifier = sent(&out).pop().expect("asked").1[1];
        let out = port.step(
            Duration::ZERO,
            heard(SUPPLICANT, &response(identifier, eap::IDENTITY, &identity)),
        );
        assert!(
            out.iter().any(|output| matches!(
                output,
                Output::Failed {
                    failure: Failure::Identity,
                    ..
                }
            )),
            "{} octets",
            identity.len()
        );
        assert!(asked(&out).is_none());
        assert_eq!(sent(&out), NO_PACKET, "{} octets", identity.len());
    }
}

/// Verifies: REQ-NET-813. Technique: partition. Oracle: specification.
/// Partition over what a station may send that is not acted on: a frame
/// from a group address, no PDU, a PDU of another kind, no EAP packet, a
/// request, a response other than the identity first, a response while
/// the server is asked.
#[test]
fn what_a_station_may_not_send_is_disregarded_with_its_reason() {
    let mut port = operating();
    let group = port.step(Duration::ZERO, heard(PAE_GROUP, &pdu(Kind::Start, &[])));
    assert_eq!(disregarded(&group), [Disregard::Group]);
    let cut = port.step(Duration::ZERO, heard(SUPPLICANT, &[3, 1]));
    assert_eq!(
        disregarded(&cut),
        [Disregard::Pdu(eapol::Error::HeaderCutShort(2))]
    );
    for kind in [
        Kind::Key,
        Kind::Mka,
        Kind::AnnouncementGeneric,
        Kind::Other(0x40),
    ] {
        let out = port.step(Duration::ZERO, heard(SUPPLICANT, &pdu(kind, &[])));
        assert_eq!(disregarded(&out), [Disregard::Kind(kind)]);
    }
    let out = port.step(Duration::ZERO, heard(SUPPLICANT, &pdu(Kind::Eap, &[2, 1])));
    assert_eq!(
        disregarded(&out),
        [Disregard::Eap(eap::Error::HeaderCutShort(2))]
    );
    let out = port.step(
        Duration::ZERO,
        heard(SUPPLICANT, &pdu(Kind::Eap, &challenge(1))),
    );
    assert_eq!(disregarded(&out), [Disregard::Code(Code::Request)]);

    let out = port.step(Duration::ZERO, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
    let identifier = sent(&out).pop().expect("asked").1[1];
    let out = port.step(
        Duration::ZERO,
        heard(SUPPLICANT, &response(identifier, EAP_TLS, &[])),
    );
    assert_eq!(
        disregarded(&out),
        [Disregard::Unexpected],
        "the identity comes first"
    );
    let out = port.step(
        Duration::ZERO,
        heard(SUPPLICANT, &response(identifier, eap::IDENTITY, b"d")),
    );
    assert!(asked(&out).is_some());
    let out = port.step(
        Duration::ZERO,
        heard(SUPPLICANT, &response(identifier, eap::IDENTITY, b"d")),
    );
    assert_eq!(
        disregarded(&out),
        [Disregard::Unexpected],
        "the server is asked already"
    );
}

/// Verifies: REQ-NET-813. Technique: partition. Oracle: specification.
/// An admitted station's late response is disregarded.
#[test]
fn a_response_from_an_admitted_station_is_disregarded() {
    let mut port = operating();
    admitted(&mut port, Duration::ZERO, SUPPLICANT, Lifetime::Configured);
    let out = port.step(
        Duration::ZERO,
        heard(SUPPLICANT, &response(1, eap::IDENTITY, b"device")),
    );
    assert_eq!(disregarded(&out), [Disregard::Unexpected]);
}

/// Verifies: REQ-NET-819. Technique: state-transition. Oracle: specification.
/// A station answering the port's own Request/Identity is asked nothing
/// more of its identity: the server is asked at once. One answering
/// another identifier is asked anew.
#[test]
fn an_answer_to_the_group_s_request_goes_to_the_server_at_once() {
    let mut port = Port::new(Configuration::default());
    let out = port.step(Duration::ZERO, Input::Enabled);
    let identifier = sent(&out)[0].1[1];
    let out = port.step(
        Duration::ZERO,
        heard(SUPPLICANT, &response(identifier, eap::IDENTITY, b"device")),
    );
    assert_eq!(sent(&out), NO_PACKET);
    let (station, _, identity, eap) = asked(&out).expect("asked");
    assert_eq!((station, identity.as_slice()), (SUPPLICANT, &b"device"[..]));
    assert_eq!(eap[1], identifier);

    let out = port.step(
        Duration::ZERO,
        heard(
            NEIGHBOUR,
            &response(identifier.wrapping_add(9), eap::IDENTITY, b"other"),
        ),
    );
    assert!(asked(&out).is_none());
    assert_eq!(sent(&out).pop().expect("asked anew").0, NEIGHBOUR);
}

/// Verifies: REQ-NET-812. Technique: scenario. Oracle: specification.
/// Several stations on one port: each authenticated on its own, the port
/// open to each alone.
#[test]
fn two_stations_on_one_port_are_each_admitted_on_their_own() {
    let mut port = operating();
    admitted(&mut port, Duration::ZERO, SUPPLICANT, Lifetime::Configured);
    let attempt = identified(&mut port, Duration::ZERO, NEIGHBOUR);
    assert!(port.authorised(SUPPLICANT));
    assert!(!port.authorised(NEIGHBOUR));
    port.step(
        Duration::ZERO,
        Input::Answered {
            station: NEIGHBOUR,
            attempt,
            answer: Answer::Reject { eap: None },
        },
    );
    assert!(
        port.authorised(SUPPLICANT),
        "one station's refusal is its own"
    );
    assert!(!port.authorised(NEIGHBOUR));
    assert_eq!(port.stations(), 2);
}

/// Verifies: REQ-NET-817, REQ-NET-822. Technique: boundary. Oracle: specification.
/// Boundary of the sessions: a full port gives a newcomer the place of its
/// oldest station not admitted, and none where every one is.
#[test]
fn a_full_port_makes_room_only_from_stations_not_admitted() {
    let configuration = Configuration {
        most_stations: 2,
        ..Configuration::default()
    };
    let third = Station([0x52, 0x54, 0x00, 0x00, 0x00, 0x03]);
    let mut port = Port::new(configuration);
    port.step(Duration::ZERO, Input::Enabled);
    admitted(&mut port, Duration::ZERO, SUPPLICANT, Lifetime::Configured);
    let waiting = identified(&mut port, timers().retransmission, NEIGHBOUR);
    let out = port.step(
        timers().retransmission * 2,
        heard(third, &pdu(Kind::Start, &[])),
    );
    assert!(out.contains(&Output::Withdraw {
        station: NEIGHBOUR,
        attempt: waiting
    }));
    assert_eq!(sent(&out).pop().expect("asked").0, third);
    assert_eq!(port.stations(), 2);

    let mut port = Port::new(configuration);
    port.step(Duration::ZERO, Input::Enabled);
    admitted(&mut port, Duration::ZERO, SUPPLICANT, Lifetime::Configured);
    admitted(&mut port, Duration::ZERO, NEIGHBOUR, Lifetime::Configured);
    let out = port.step(Duration::ZERO, heard(third, &pdu(Kind::Start, &[])));
    assert_eq!(disregarded(&out), [Disregard::Full]);
    let out = port.step(
        Duration::ZERO,
        heard(third, &response(1, eap::IDENTITY, b"x")),
    );
    assert_eq!(disregarded(&out), [Disregard::Full]);
    assert!(port.authorised(SUPPLICANT) && port.authorised(NEIGHBOUR));
}

/// Verifies: REQ-NET-812. Technique: state-transition. Oracle: specification.
/// An answer that comes while the station is asked, not the server, opens
/// nothing; nor does one for a session that holds.
#[test]
fn an_answer_while_no_server_is_asked_opens_nothing() {
    let mut port = operating();
    let out = port.step(Duration::ZERO, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
    assert!(asked(&out).is_none());
    let out = port.step(
        Duration::ZERO,
        Input::Answered {
            station: SUPPLICANT,
            attempt: Attempt(1),
            answer: Answer::Accept {
                eap: None,
                lifetime: Lifetime::Configured,
            },
        },
    );
    assert_eq!(sent(&out), NO_PACKET);
    assert!(!port.authorised(SUPPLICANT));
}

/// Verifies: REQ-NET-812. Technique: state-transition. Oracle: specification.
/// An answer for an attempt other than the one the server is asked for
/// opens nothing, though the session awaits the server.
#[test]
fn an_answer_to_another_attempt_than_the_one_asked_opens_nothing() {
    let mut port = operating();
    let attempt = identified(&mut port, Duration::ZERO, SUPPLICANT);
    let out = port.step(
        Duration::ZERO,
        Input::Answered {
            station: SUPPLICANT,
            attempt: Attempt(attempt.0 + 1),
            answer: Answer::Accept {
                eap: None,
                lifetime: Lifetime::Configured,
            },
        },
    );
    assert_eq!(sent(&out), NO_PACKET);
    assert!(!port.authorised(SUPPLICANT));
}

/// Verifies: REQ-NET-886, REQ-NET-812, REQ-NET-818. Technique: decision-table. Oracle: specification.
/// The decision of what goes to the station at the server's verdict, by
/// its table: the answer's type (A: an Accept) and whether it carried an
/// EAP packet (B). The station is sent the packet carried exactly where B
/// holds, and the port opens exactly where A holds -- B decides nothing
/// of access (RFC 3579 section 2.6.3), A nothing of what is sent (RFC 4137
/// Figure 12: `SUCCESS2` and `FAILURE2` both send the server's packet). Rows 1
/// and 2 differ in A alone, 1 and 3 in B alone.
#[test]
fn what_is_sent_and_whether_the_port_opens_are_decided_apart() {
    let rows: [(bool, bool); 4] = [(true, true), (false, true), (true, false), (false, false)];
    for (accept, carried) in rows {
        let eap = carried.then(|| outcome(Code::Success, 1));
        let answer = if accept {
            Answer::Accept {
                eap: eap.clone(),
                lifetime: Lifetime::Configured,
            }
        } else {
            Answer::Reject { eap: eap.clone() }
        };
        let mut port = operating();
        let attempt = identified(&mut port, Duration::ZERO, SUPPLICANT);
        let out = port.step(Duration::ZERO, answering(attempt, answer));
        let expected: Vec<_> = eap.into_iter().map(|packet| (SUPPLICANT, packet)).collect();
        assert_eq!(sent(&out), expected, "accept {accept}, carried {carried}");
        assert_eq!(
            port.authorised(SUPPLICANT),
            accept,
            "accept {accept}, carried {carried}"
        );
    }
}

/// Verifies: REQ-NET-817. Technique: boundary. Oracle: specification.
/// Boundary of the identity, three values at each end: none, one and two
/// octets; one below, at and one above what a User-Name holds.
#[test]
fn an_identity_s_length_is_bounded_at_a_user_name_s() {
    for (length, passed) in [
        (0, false),
        (1, true),
        (2, true),
        (IDENTITY_LONGEST - 1, true),
        (IDENTITY_LONGEST, true),
        (IDENTITY_LONGEST + 1, false),
    ] {
        let mut port = operating();
        let out = port.step(Duration::ZERO, heard(SUPPLICANT, &pdu(Kind::Start, &[])));
        let identifier = sent(&out).pop().expect("asked").1[1];
        let identity = vec![b'a'; length];
        let out = port.step(
            Duration::ZERO,
            heard(SUPPLICANT, &response(identifier, eap::IDENTITY, &identity)),
        );
        assert_eq!(asked(&out).is_some(), passed, "{length} octets");
    }
}

/// Verifies: REQ-NET-817. Technique: boundary. Oracle: specification.
/// Boundary of the server's request, three values: one below, at and one
/// above what a frame carries.
#[test]
fn a_challenge_s_length_is_bounded_at_a_frame_s() {
    for (length, passed) in [
        (EAP_LONGEST - 1, true),
        (EAP_LONGEST, true),
        (EAP_LONGEST + 1, false),
    ] {
        let said = u16::try_from(length).expect("short");
        let mut request = vec![Code::Request.octet(), 3];
        request.extend_from_slice(&said.to_be_bytes());
        request.resize(length, EAP_TLS);
        let mut port = operating();
        let attempt = identified(&mut port, Duration::ZERO, SUPPLICANT);
        let out = port.step(
            Duration::ZERO,
            Input::Answered {
                station: SUPPLICANT,
                attempt,
                answer: Answer::Challenge(request.clone()),
            },
        );
        assert_eq!(
            sent(&out) == [(SUPPLICANT, request)],
            passed,
            "{length} octets"
        );
    }
}

/// Verifies: REQ-NET-820. Technique: boundary. Oracle: specification.
/// Boundary of a Session-Timeout, three values around the least lifetime:
/// below it raised, at and above it kept.
#[test]
fn a_session_timeout_is_raised_to_the_least_lifetime() {
    let least = timers().least_lifetime;
    let second = timers().retransmission;
    for (given, kept) in [
        (least.saturating_sub(second), least),
        (least, least),
        (least + second, least + second),
    ] {
        let mut port = operating();
        let attempt = identified(&mut port, Duration::ZERO, SUPPLICANT);
        let out = port.step(
            Duration::ZERO,
            Input::Answered {
                station: SUPPLICANT,
                attempt,
                answer: Answer::Accept {
                    eap: None,
                    lifetime: Lifetime::Reauthenticate(given),
                },
            },
        );
        assert_eq!(wake(&out), Some(kept));
    }
}

/// Verifies: REQ-NET-817. Technique: boundary. Oracle: specification.
/// Boundary of the sessions, three values: a port of one, two and three
/// places, filled by admitted stations, refuses the next newcomer.
#[test]
fn the_sessions_are_bounded_by_the_configuration() {
    let stations = [
        SUPPLICANT,
        NEIGHBOUR,
        Station([0x52, 0x54, 0x00, 0x00, 0x00, 0x03]),
        Station([0x52, 0x54, 0x00, 0x00, 0x00, 0x04]),
    ];
    for most_stations in 1..=3 {
        let mut port = Port::new(Configuration {
            most_stations,
            ..Configuration::default()
        });
        port.step(Duration::ZERO, Input::Enabled);
        for station in &stations[..most_stations] {
            admitted(&mut port, Duration::ZERO, *station, Lifetime::Configured);
        }
        let out = port.step(
            Duration::ZERO,
            heard(stations[most_stations], &pdu(Kind::Start, &[])),
        );
        assert_eq!(
            disregarded(&out),
            [Disregard::Full],
            "{most_stations} places"
        );
        assert_eq!(port.stations(), most_stations);
    }
}

/// Verifies: REQ-NET-819. Technique: decision-table. Oracle: specification.
/// The decision of an answer to the port's own request, by its table: a
/// Response/Identity (A) of the port's identifier (B) goes to the server
/// at once; with A or B false the station is asked anew. Rows 1 and 2
/// differ in B alone, rows 1 and 3 in A alone.
#[test]
fn an_answer_to_the_port_s_request_is_decided_by_both_conditions() {
    let rows: [(u8, bool, bool); 3] = [
        (eap::IDENTITY, true, true),
        (eap::IDENTITY, false, false),
        (EAP_TLS, true, false),
    ];
    for (kind, same, direct) in rows {
        let mut port = Port::new(Configuration::default());
        let out = port.step(Duration::ZERO, Input::Enabled);
        let identifier = sent(&out)[0].1[1];
        let heard_identifier = if same {
            identifier
        } else {
            identifier.wrapping_add(1)
        };
        let out = port.step(
            Duration::ZERO,
            heard(SUPPLICANT, &response(heard_identifier, kind, b"device")),
        );
        assert_eq!(asked(&out).is_some(), direct, "type {kind}, same {same}");
        assert_eq!(sent(&out).is_empty(), direct, "type {kind}, same {same}");
    }
}

/// Verifies: REQ-NET-829. Technique: scenario. Oracle: specification.
/// A station that waits to be asked, plugged in behind an unmanaged
/// switch beside an admitted one: the port's group request no longer goes
/// out, but the locked bridge port's notice of the newcomer has it asked
/// at once, and it is admitted on its own; the admitted station's port is
/// untouched throughout.
#[test]
fn a_station_seen_beside_an_admitted_one_is_asked_at_once() {
    let mut port = operating();
    admitted(&mut port, Duration::ZERO, SUPPLICANT, Lifetime::Configured);
    let later = timers().initiation * 2;
    let out = port.step(later, Input::Woken);
    assert_eq!(
        sent(&out),
        NO_PACKET,
        "no group request while a station is known"
    );
    let out = port.step(later, Input::Seen(NEIGHBOUR));
    let (to, request) = sent(&out).pop().expect("the newcomer asked");
    assert_eq!(to, NEIGHBOUR);
    assert_eq!(
        eap::Packet::read(&request).expect("reads").kind(),
        Some(eap::IDENTITY)
    );
    let out = port.step(
        later,
        heard(NEIGHBOUR, &response(request[1], eap::IDENTITY, b"printer")),
    );
    let (station, attempt, identity, _) = asked(&out).expect("the server asked");
    assert_eq!((station, identity.as_slice()), (NEIGHBOUR, &b"printer"[..]));
    port.step(
        later,
        Input::Answered {
            station: NEIGHBOUR,
            attempt,
            answer: Answer::Accept {
                eap: None,
                lifetime: Lifetime::Configured,
            },
        },
    );
    assert!(port.authorised(NEIGHBOUR));
    assert!(port.authorised(SUPPLICANT));
}

/// Verifies: REQ-NET-829, REQ-NET-817. Technique: partition. Oracle: specification.
/// Partition over the stations a notice may name: one the port holds a
/// session of changes nothing; a group address and a port whose link does
/// not operate are disregarded with their reason; a newcomer on a full
/// port takes the place of the oldest not admitted, withdrawing its
/// attempt, and finds none where every station is admitted.
#[test]
fn a_station_seen_is_bounded_like_any_newcomer() {
    let mut port = operating();
    identified(&mut port, Duration::ZERO, SUPPLICANT);
    assert_eq!(
        port.step(Duration::ZERO, Input::Seen(SUPPLICANT))
            .into_iter()
            .filter(|output| !matches!(output, Output::Wake(_)))
            .collect::<Vec<_>>(),
        NOTHING,
        "a station known already"
    );
    let out = port.step(Duration::ZERO, Input::Seen(PAE_GROUP));
    assert_eq!(disregarded(&out), [Disregard::Group]);
    let mut closed = Port::new(Configuration::default());
    let out = closed.step(Duration::ZERO, Input::Seen(NEIGHBOUR));
    assert_eq!(disregarded(&out), [Disregard::Disabled]);
    assert_eq!(closed.stations(), 0);

    let mut full = Port::new(Configuration {
        most_stations: 1,
        ..Configuration::default()
    });
    full.step(Duration::ZERO, Input::Enabled);
    let waiting = identified(&mut full, Duration::ZERO, SUPPLICANT);
    let out = full.step(Duration::ZERO, Input::Seen(NEIGHBOUR));
    assert!(out.contains(&Output::Withdraw {
        station: SUPPLICANT,
        attempt: waiting
    }));
    assert_eq!(sent(&out).pop().expect("asked").0, NEIGHBOUR);

    let mut admitted_only = Port::new(Configuration {
        most_stations: 1,
        ..Configuration::default()
    });
    admitted_only.step(Duration::ZERO, Input::Enabled);
    admitted(
        &mut admitted_only,
        Duration::ZERO,
        SUPPLICANT,
        Lifetime::Configured,
    );
    let out = admitted_only.step(Duration::ZERO, Input::Seen(NEIGHBOUR));
    assert_eq!(disregarded(&out), [Disregard::Full]);
    assert_eq!(sent(&out), NO_PACKET);
}

/// Verifies: REQ-NET-812. Technique: decision-table. Oracle: specification.
/// The decision that opens the port, by its table: the session awaits the
/// server (A), the answer names the attempt it awaits (B), and the answer
/// is an Accept (C). Row 1 opens; rows 1 and 2 differ in A alone, 1 and 3
/// in B alone, 1 and 4 in C alone, and each pair in the outcome -- the
/// MC/DC set of rule 12.
#[test]
fn the_port_opens_only_where_each_condition_of_its_decision_holds() {
    let rows: [(bool, bool, bool, bool); 4] = [
        (true, true, true, true),
        (false, true, true, false),
        (true, false, true, false),
        (true, true, false, false),
    ];
    for (awaits_server, its_attempt, accept, opens) in rows {
        let mut port = operating();
        let attempt = identified(&mut port, Duration::ZERO, SUPPLICANT);
        if !awaits_server {
            // The server's challenge: the same attempt now awaits the
            // station.
            port.step(
                Duration::ZERO,
                Input::Answered {
                    station: SUPPLICANT,
                    attempt,
                    answer: Answer::Challenge(challenge(7)),
                },
            );
        }
        let answer = if accept {
            Answer::Accept {
                eap: None,
                lifetime: Lifetime::Configured,
            }
        } else {
            Answer::Reject { eap: None }
        };
        let out = port.step(
            Duration::ZERO,
            Input::Answered {
                station: SUPPLICANT,
                attempt: if its_attempt {
                    attempt
                } else {
                    Attempt(attempt.0 + 1)
                },
                answer,
            },
        );
        let row = (awaits_server, its_attempt, accept);
        assert_eq!(port.authorised(SUPPLICANT), opens, "{row:?}");
        assert_eq!(
            out.contains(&Output::Authorised {
                station: SUPPLICANT,
                attempt
            }),
            opens,
            "{row:?}"
        );
    }
}

/// What a station sends, or the server answers, as a run reads it.
#[derive(Debug, Clone)]
enum Step {
    /// A Start from a station.
    Start(usize),
    /// A Logoff from a station.
    Logoff(usize),
    /// A response of an identifier and a type.
    Response(usize, u8, u8),
    /// A response of a type to the last request the station was sent, or
    /// to the group's.
    Reply(usize, u8),
    /// Octets from a station.
    Octets(usize, Vec<u8>),
    /// The server's answer to an attempt.
    Answer(usize, u64, u8),
    /// The server's answer to the station's attempt asked last.
    Verdict(usize, u8),
    /// Time passes, and the port is woken.
    Later(u16),
    /// The link stops, or comes back.
    Link(bool),
    /// A Disconnect or a reauthentication asked.
    Asked(usize, bool),
    /// A station seen on the link.
    Seen(usize),
}

/// The stations a run speaks for: three, and the group address.
const STATIONS: [Station; 4] = [
    SUPPLICANT,
    NEIGHBOUR,
    Station([0x52, 0x54, 0x00, 0x00, 0x00, 0x03]),
    PAE_GROUP,
];

/// Any step: most aimed at the request outstanding and the attempt asked,
/// so that runs reach the server and its verdicts.
fn step() -> impl Strategy<Value = Step> {
    let kind = || prop_oneof![Just(eap::IDENTITY), Just(EAP_TLS)];
    prop_oneof![
        2 => (0..4_usize).prop_map(Step::Start),
        1 => (0..4_usize).prop_map(Step::Logoff),
        1 => (0..4_usize, any::<u8>(), kind())
            .prop_map(|(station, identifier, kind)| Step::Response(station, identifier, kind)),
        3 => (0..4_usize, kind()).prop_map(|(station, kind)| Step::Reply(station, kind)),
        1 => (0..4_usize, proptest::collection::vec(any::<u8>(), 0..24))
            .prop_map(|(station, octets)| Step::Octets(station, octets)),
        1 => (0..4_usize, 0..12_u64, 0..ANSWERS)
            .prop_map(|(station, attempt, answer)| Step::Answer(station, attempt, answer)),
        3 => (0..4_usize, 0..ANSWERS).prop_map(|(station, answer)| Step::Verdict(station, answer)),
        2 => any::<u16>().prop_map(Step::Later),
        1 => any::<bool>().prop_map(Step::Link),
        1 => (0..4_usize, any::<bool>())
            .prop_map(|(station, disconnect)| Step::Asked(station, disconnect)),
        1 => (0..4_usize).prop_map(Step::Seen),
    ]
}

/// How many answers of the server's a run chooses from.
const ANSWERS: u8 = 11;

/// The server's answer of `kind`, for a run: each verdict with its EAP
/// outcome, without one, with the contradictory one and with octets that
/// are no packet; an Accept of each lifetime.
fn answer(kind: u8) -> Answer {
    let accept = |eap| Answer::Accept {
        eap,
        lifetime: Lifetime::Configured,
    };
    match kind {
        0 => Answer::Challenge(challenge(5)),
        1 => accept(None),
        2 => Answer::Accept {
            eap: Some(outcome(Code::Success, 5)),
            lifetime: Lifetime::End(Duration::ZERO),
        },
        3 => Answer::Reject { eap: None },
        4 => accept(Some(outcome(Code::Success, 5))),
        5 => accept(Some(outcome(Code::Failure, 6))),
        6 => Answer::Reject {
            eap: Some(outcome(Code::Failure, 5)),
        },
        7 => Answer::Reject {
            eap: Some(outcome(Code::Success, 6)),
        },
        8 => accept(Some(vec![3, 5, 0])),
        9 => Answer::Accept {
            eap: None,
            lifetime: Lifetime::Reauthenticate(timers().held * 3 / 2),
        },
        _ => Answer::Unreachable,
    }
}

/// How long the session an Accept of `lifetime` admits lives without a
/// reauthentication completed: its Session-Timeout, else the configured
/// period.
fn lifetime_of(lifetime: Lifetime) -> Duration {
    match lifetime {
        Lifetime::Configured => timers().reauthentication,
        Lifetime::Reauthenticate(period) => period.max(timers().least_lifetime),
        Lifetime::End(period) => period,
    }
}

/// The EAP packet `answer` carried for the station: a challenge's request
/// or a verdict's outcome, its octets as far as its Length says.
fn carried(answer: &Answer) -> Option<Vec<u8>> {
    let octets = match answer {
        Answer::Challenge(request) => Some(request),
        Answer::Accept { eap, .. } | Answer::Reject { eap } => eap.as_ref(),
        Answer::Unreachable => None,
    }?;
    eap::Packet::read(octets)
        .ok()
        .map(|packet| packet.octets().to_vec())
}

/// The attempts of a run: those asked of the server and not yet ended,
/// and those ended; what the program keeps of each.
#[derive(Default)]
struct Ledger {
    /// Asked, not ended.
    pending: BTreeSet<(Station, Attempt)>,
    /// Ended.
    ended: BTreeSet<(Station, Attempt)>,
}

impl Ledger {
    /// `attempt` of `station` ends: by an Authorised or a Withdraw it must
    /// be pending; by a Failed it may also be one never asked, but never
    /// one that ended already.
    fn end(&mut self, station: Station, attempt: Attempt, asked_only: bool) {
        let key = (station, attempt);
        assert!(!self.ended.contains(&key), "{key:?} ends once");
        let was = self.pending.remove(&key);
        assert!(was || !asked_only, "{key:?} was asked");
        if was {
            self.ended.insert(key);
        }
    }

    /// What one step asked, held to every invariant of a run.
    fn check(&mut self, out: &[Output], now: Duration, accepted: Option<(Station, Attempt)>) {
        for output in out {
            match output {
                Output::Authorised { station, attempt } => {
                    assert_eq!(Some((*station, *attempt)), accepted, "by an Accept alone");
                    self.end(*station, *attempt, true);
                }
                Output::Withdraw { station, attempt } => self.end(*station, *attempt, true),
                Output::Failed {
                    station, attempt, ..
                } => self.end(*station, *attempt, false),
                Output::Ask {
                    station,
                    attempt,
                    identity,
                    ..
                } => {
                    assert!((1..=IDENTITY_LONGEST).contains(&identity.len()));
                    assert!(!self.ended.contains(&(*station, *attempt)));
                    assert!(
                        self.pending
                            .iter()
                            .all(|(known, other)| known != station || other == attempt),
                        "one attempt of a station asked at once"
                    );
                    self.pending.insert((*station, *attempt));
                }
                Output::Wake(at) => assert!(*at >= now, "never woken in the past"),
                Output::Transmit { pdu, .. } => {
                    let read = Pdu::read(pdu).expect("what is sent reads");
                    assert_eq!(read.kind(), Kind::Eap);
                    assert!(read.body().len() <= EAP_LONGEST);
                    assert!(eap::Packet::read(read.body()).is_ok());
                }
                Output::Unauthorised { .. } | Output::Kept { .. } | Output::Disregarded { .. } => {}
            }
        }
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-NET-812, REQ-NET-817, REQ-NET-822, REQ-NET-885, REQ-NET-886. Technique: property. Oracle: invariant.
    /// Properties of every run: the port opens to a station only in the
    /// step that hands it an Accept of the attempt the server was asked
    /// for it and that has not ended; it holds no more sessions than its
    /// bound; it never asks to be woken before now; every PDU it sends is
    /// EAP a frame carries; every EAP packet it sends is its own
    /// Request/Identity or, byte for byte, one a server's answer of the
    /// run carried -- and every Success or Failure it sends is, byte for
    /// byte, the one the answer of that very step carried, to that
    /// answer's station; an admitted station's port is closed by its
    /// EAPOL-Start or Logoff past `retryMax` only once the lifetime its
    /// last Accept gave has ended; and every attempt asked ends in exactly
    /// one of Authorised, Failed and Withdraw -- the link lost at the run's
    /// end ends every one still open.
    #[test]
    fn no_port_opens_without_an_accept_and_every_bound_holds(
        steps in proptest::collection::vec(step(), 0..64),
    ) {
        let configuration = Configuration {
            most_stations: 2,
            ..Configuration::default()
        };
        let mut port = Port::new(configuration);
        let mut now = Duration::ZERO;
        let mut ledger = Ledger::default();
        let mut requests: BTreeMap<Station, u8> = BTreeMap::new();
        let mut attempts: BTreeMap<Station, Attempt> = BTreeMap::new();
        let mut served: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut lapses: BTreeMap<Station, Duration> = BTreeMap::new();
        ledger.check(&port.step(now, Input::Enabled), now, None);
        for step in steps {
            let before: Vec<bool> = STATIONS.iter().map(|station| port.authorised(*station)).collect();
            let mut accepted = None;
            let mut accepted_for = None;
            let mut answered = None;
            let start = pdu(Kind::Start, &[]);
            let logoff = pdu(Kind::Logoff, &[]);
            let responded;
            let out = match step {
                Step::Start(at) => port.step(now, heard(STATIONS[at], &start)),
                Step::Logoff(at) => port.step(now, heard(STATIONS[at], &logoff)),
                Step::Response(at, identifier, kind) => {
                    responded = response(identifier, kind, b"device");
                    port.step(now, heard(STATIONS[at], &responded))
                }
                Step::Reply(at, kind) => {
                    let identifier = requests
                        .get(&STATIONS[at])
                        .or_else(|| requests.get(&PAE_GROUP))
                        .copied()
                        .unwrap_or(0);
                    responded = response(identifier, kind, b"device");
                    port.step(now, heard(STATIONS[at], &responded))
                }
                Step::Octets(at, octets) => port.step(now, heard(STATIONS[at], &octets)),
                Step::Answer(at, attempt, kind) => {
                    let answer = answer(kind);
                    if let Answer::Accept { lifetime, .. } = answer {
                        accepted = Some((STATIONS[at], Attempt(attempt)));
                        accepted_for = Some(lifetime_of(lifetime));
                    }
                    answered = Some((STATIONS[at], carried(&answer)));
                    port.step(now, Input::Answered { station: STATIONS[at], attempt: Attempt(attempt), answer })
                }
                Step::Verdict(at, kind) => {
                    let attempt = attempts.get(&STATIONS[at]).copied().unwrap_or(Attempt(0));
                    let answer = answer(kind);
                    if let Answer::Accept { lifetime, .. } = answer {
                        accepted = Some((STATIONS[at], attempt));
                        accepted_for = Some(lifetime_of(lifetime));
                    }
                    answered = Some((STATIONS[at], carried(&answer)));
                    port.step(now, Input::Answered { station: STATIONS[at], attempt, answer })
                }
                Step::Later(seconds) => {
                    now += timers().retransmission * u32::from(seconds % 4000);
                    port.step(now, Input::Woken)
                }
                Step::Link(up) => port.step(now, if up { Input::Enabled } else { Input::Disabled }),
                Step::Asked(at, true) => port.step(now, Input::Disconnect(STATIONS[at])),
                Step::Asked(at, false) => port.step(now, Input::Reauthenticate(STATIONS[at])),
                Step::Seen(at) => port.step(now, Input::Seen(STATIONS[at])),
            };
            ledger.check(&out, now, accepted);
            if let Some((_, Some(packet))) = &answered {
                served.insert(packet.clone());
            }
            for (to, packet) in sent(&out) {
                let own = packet == eap::request_identity(packet[1]);
                prop_assert!(own || served.contains(&packet), "sent only what was served: {:?}", packet);
                if matches!(Code::of(packet[0]), Code::Success | Code::Failure) {
                    let outcome_carried = answered
                        .clone()
                        .and_then(|(station, carried)| Some((station, carried?)));
                    prop_assert_eq!(outcome_carried, Some((to, packet)), "an outcome the step's answer carried");
                }
            }
            for output in &out {
                match output {
                    Output::Transmit { to, pdu } => {
                        let body = Pdu::read(pdu).expect("reads").body().to_vec();
                        if body[0] == Code::Request.octet() {
                            requests.insert(*to, body[1]);
                        }
                    }
                    Output::Ask { station, attempt, .. } => {
                        attempts.insert(*station, *attempt);
                    }
                    Output::Authorised { station, .. } => {
                        if let Some(lifetime) = accepted_for {
                            lapses.insert(*station, now + lifetime);
                        }
                    }
                    Output::Unauthorised {
                        station,
                        closure: Closure::Failed(Failure::Restarted),
                    } => {
                        let ends = lapses.get(station).copied().unwrap_or_default();
                        prop_assert!(now >= ends, "a forged Start closes no port within its lifetime");
                    }
                    _ => {}
                }
            }
            for (index, station) in STATIONS.iter().enumerate() {
                if port.authorised(*station) && !before[index] {
                    prop_assert_eq!(accepted.map(|(accepted, _)| accepted), Some(*station));
                }
            }
            prop_assert!(!port.authorised(PAE_GROUP));
            prop_assert!(port.stations() <= configuration.most_stations);
        }
        ledger.check(&port.step(now, Input::Disabled), now, None);
        prop_assert!(ledger.pending.is_empty(), "every attempt asked ended: {:?}", ledger.pending);
    }
}
