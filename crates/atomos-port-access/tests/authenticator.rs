// SPDX-License-Identifier: Apache-2.0

//! The authenticator of one port, driven as its program drives it: the
//! frames a port hears, its link, the server's answers and the times it
//! asked to be woken at -- and what it asks: the PDUs it sends, the
//! requests to the server, the port opened and closed to each station.
//!
//! Each test names the requirement of decision 0433 it verifies
//! (REQ-NET-812 to REQ-NET-829). Their expected values come from RFC
//! 4137's pass-through backend (every response to the server, every
//! request to the station, the server's verdict decides), RFC 3748 section
//! 4 (identifiers match), RFC 3580's Session-Timeout and
//! Termination-Action, RFC 5176 (a Disconnect ends
//! the session), research network-isolation section 3.2 (several
//! stations, sessions kept while RADIUS is down, no fail-open) and the
//! times decision 0433 states -- never from the code.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use atomos_port_access::authenticator::{
    Answer, Attempt, Closure, Configuration, Disregard, EAP_LONGEST, Failure, Input, Lifetime,
    Output, Port, Timers,
};
use atomos_port_access::eap::{self, Code, IDENTITY_LONGEST};
use atomos_port_access::eapol::{self, Kind, PAE_GROUP, Pdu, Station};
use proptest::prelude::*;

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

/// Verifies: REQ-NET-812. Technique: scenario. Oracle: specification.
/// The whole exchange: a Start, the identity, the server's challenge passed
/// on, the station's response passed back, the Accept's Success sent and
/// the port opened to the station alone (RFC 4137's pass-through).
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
                eap: Some(eap::success(7).to_vec()),
                lifetime: Lifetime::Configured,
            },
        },
    );
    assert_eq!(sent(&out), [(SUPPLICANT, eap::success(7).to_vec())]);
    assert!(out.contains(&Output::Authorised {
        station: SUPPLICANT,
        attempt
    }));
    assert!(port.authorised(SUPPLICANT));
    assert!(!port.authorised(NEIGHBOUR));
    assert_eq!(wake(&out), Some(timers().reauthentication));
}

/// Verifies: REQ-NET-812. Technique: partition. Oracle: specification.
/// An Accept without EAP is said by a Success of the authenticator's own,
/// of the last request's identifier; one carrying another code likewise.
#[test]
fn an_accept_without_its_success_sends_one_of_the_authenticator_s() {
    let mut port = operating();
    let attempt = identified(&mut port, Duration::ZERO, SUPPLICANT);
    let out = port.step(
        Duration::ZERO,
        Input::Answered {
            station: SUPPLICANT,
            attempt,
            answer: Answer::Accept {
                eap: Some(eap::failure(9).to_vec()),
                lifetime: Lifetime::Configured,
            },
        },
    );
    let (_, success) = sent(&out).pop().expect("a success");
    let read = eap::Packet::read(&success).expect("reads");
    assert_eq!(read.code(), Code::Success);
    assert_eq!(read.identifier(), 1, "the Request/Identity's");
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
                eap: Some(eap::failure(1).to_vec()),
            },
        },
    );
    assert_eq!(sent(&out), [(SUPPLICANT, eap::failure(1).to_vec())]);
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

/// Verifies: REQ-NET-818. Technique: partition. Oracle: specification.
/// A Reject without EAP is said by a Failure of the authenticator's own.
#[test]
fn a_reject_without_its_failure_sends_one_of_the_authenticator_s() {
    let mut port = operating();
    let attempt = identified(&mut port, Duration::ZERO, SUPPLICANT);
    let out = port.step(
        Duration::ZERO,
        Input::Answered {
            station: SUPPLICANT,
            attempt,
            answer: Answer::Reject { eap: None },
        },
    );
    assert_eq!(sent(&out), [(SUPPLICANT, eap::failure(1).to_vec())]);
}

/// Verifies: REQ-NET-817. Technique: partition. Oracle: specification.
/// A challenge that carries no request, or one longer than a frame, fails
/// the attempt; the station is sent nothing of it.
#[test]
fn a_challenge_without_a_request_a_station_may_be_sent_fails() {
    let too_long = {
        let length = u16::try_from(EAP_LONGEST + 1).expect("short");
        let mut request = vec![Code::Request.octet(), 3];
        request.extend_from_slice(&length.to_be_bytes());
        request.resize(EAP_LONGEST + 1, EAP_TLS);
        request
    };
    for answer in [eap::success(3).to_vec(), vec![1, 3, 0], too_long] {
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
        assert_eq!(sent(&out), [(SUPPLICANT, eap::failure(1).to_vec())]);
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

/// Verifies: REQ-NET-816, REQ-NET-828, REQ-NET-822. Technique: state-transition. Oracle: specification.
/// The server lost during a first authentication: said at once, or
/// silent past `serverTimeout`, the attempt fails -- that failure its one
/// ending -- and is held, and the port stays closed.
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
    assert!(out.contains(&Output::Failed {
        station: SUPPLICANT,
        attempt,
        failure: Failure::Unreachable
    }));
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

/// Verifies: REQ-NET-814. Technique: boundary. Oracle: specification.
/// Boundary of retransmission: one second, doubling, four times; the
/// fifth wait unanswered, the station is silent and, never admitted,
/// forgotten.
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

/// Verifies: REQ-NET-817. Technique: partition. Oracle: specification.
/// Partition over identities: one a User-Name holds is passed on as
/// given; an empty one and one longer than a User-Name holds fail the
/// attempt, and the server is asked nothing.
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

/// Verifies: REQ-NET-812, REQ-NET-818. Technique: partition. Oracle: specification.
/// A server's EAP that is no packet at all is said by the authenticator's
/// own outcome: a Success for an Accept, a Failure for a Reject.
#[test]
fn an_unreadable_outcome_of_the_server_s_is_said_by_the_authenticator_s_own() {
    let mut port = operating();
    let attempt = identified(&mut port, Duration::ZERO, SUPPLICANT);
    let out = port.step(
        Duration::ZERO,
        Input::Answered {
            station: SUPPLICANT,
            attempt,
            answer: Answer::Accept {
                eap: Some(vec![3, 1, 0]),
                lifetime: Lifetime::Configured,
            },
        },
    );
    assert_eq!(sent(&out), [(SUPPLICANT, eap::success(1).to_vec())]);
    let mut port = operating();
    let attempt = identified(&mut port, Duration::ZERO, SUPPLICANT);
    let out = port.step(
        Duration::ZERO,
        Input::Answered {
            station: SUPPLICANT,
            attempt,
            answer: Answer::Reject { eap: Some(vec![4]) },
        },
    );
    assert_eq!(sent(&out), [(SUPPLICANT, eap::failure(1).to_vec())]);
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

/// Where a session is, for the table of states and events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Where {
    /// A failure held.
    Held,
    /// The station asked, not admitted.
    AskingStation,
    /// The server asked, not admitted.
    AskingServer,
    /// Admitted.
    Admitted,
    /// Admitted, and the station asked again.
    Reauthenticating,
    /// Admitted, and the server asked again.
    Rechecking,
    /// Admitted, kept while the server was lost.
    Kept,
}

/// Every place of the table.
const PLACES: [Where; 7] = [
    Where::Held,
    Where::AskingStation,
    Where::AskingServer,
    Where::Admitted,
    Where::Reauthenticating,
    Where::Rechecking,
    Where::Kept,
];

/// An event of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    /// An EAPOL-Start.
    Start,
    /// An EAPOL-Logoff.
    Logoff,
    /// A Response/Identity of the last request's identifier.
    Identity,
    /// An Accept of the attempt asked last.
    Accept,
    /// An Accept of another attempt.
    StaleAccept,
    /// The time it asked to be woken at.
    Deadline,
    /// A Disconnect.
    Disconnect,
    /// A reauthentication asked.
    Reauthenticate,
    /// The link lost.
    LinkDown,
    /// The station seen on the link by the kernel.
    Seen,
}

/// What an event did: whether the port is open to the station after it,
/// whether the server was asked, whether the station was sent anything,
/// and why the PDU was disregarded, if it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Outcome {
    /// Open after it.
    open: bool,
    /// The server asked.
    asked: bool,
    /// The station sent a packet.
    sent: bool,
    /// Disregarded, and why.
    disregard: Option<Disregard>,
}

/// A port driven by the table's events, and what its program knows of it:
/// the time, the identifier of the last request sent to the station, the
/// attempt asked last, and when it asked to be woken.
struct Run {
    /// The port.
    port: Port,
    /// The time.
    now: Duration,
    /// The last request's identifier.
    identifier: u8,
    /// The attempt asked last.
    attempt: Attempt,
    /// When it asked to be woken.
    wake: Duration,
}

impl Run {
    /// A port whose link came up at the start of time.
    fn new() -> Self {
        let mut port = Port::new(Configuration::default());
        let out = port.step(Duration::ZERO, Input::Enabled);
        Self {
            port,
            now: Duration::ZERO,
            identifier: 0,
            attempt: Attempt(0),
            wake: wake(&out).expect("the group asked again"),
        }
    }

    /// The port with `SUPPLICANT`'s session in `place`, reached by the
    /// table's own events.
    fn placed(place: Where) -> Self {
        use Event::{Accept, Deadline, Identity, Reauthenticate, Start};
        let path: &[Event] = match place {
            Where::Held => &[Start, Identity, Deadline],
            Where::AskingStation => &[Start],
            Where::AskingServer => &[Start, Identity],
            Where::Admitted => &[Start, Identity, Accept],
            Where::Reauthenticating => &[Start, Identity, Accept, Reauthenticate],
            Where::Rechecking => &[Start, Identity, Accept, Reauthenticate, Identity],
            Where::Kept => &[Start, Identity, Accept, Reauthenticate, Identity, Deadline],
        };
        let mut run = Self::new();
        for event in path {
            run.apply(*event);
        }
        run
    }

    /// `event` told the port.
    fn apply(&mut self, event: Event) -> Outcome {
        let accept = |attempt| Input::Answered {
            station: SUPPLICANT,
            attempt,
            answer: Answer::Accept {
                eap: None,
                lifetime: Lifetime::Configured,
            },
        };
        let start = pdu(Kind::Start, &[]);
        let logoff = pdu(Kind::Logoff, &[]);
        let identity = response(self.identifier, eap::IDENTITY, b"device");
        let input = match event {
            Event::Start => heard(SUPPLICANT, &start),
            Event::Logoff => heard(SUPPLICANT, &logoff),
            Event::Identity => heard(SUPPLICANT, &identity),
            Event::Accept => accept(self.attempt),
            Event::StaleAccept => accept(Attempt(self.attempt.0 + 7)),
            Event::Deadline => {
                self.now = self.wake;
                Input::Woken
            }
            Event::Disconnect => Input::Disconnect(SUPPLICANT),
            Event::Reauthenticate => Input::Reauthenticate(SUPPLICANT),
            Event::LinkDown => Input::Disabled,
            Event::Seen => Input::Seen(SUPPLICANT),
        };
        let out = self.port.step(self.now, input);
        for (to, packet) in sent(&out) {
            if to == SUPPLICANT && packet[0] == Code::Request.octet() {
                self.identifier = packet[1];
            }
        }
        if let Some((_, attempt, _, _)) = asked(&out) {
            self.attempt = attempt;
        }
        if let Some(at) = wake(&out) {
            self.wake = at;
        }
        Outcome {
            open: self.port.authorised(SUPPLICANT),
            asked: asked(&out).is_some(),
            sent: sent(&out).iter().any(|(to, _)| *to == SUPPLICANT),
            disregard: disregarded(&out).pop(),
        }
    }
}

/// A cell of the table: open after the event, the server asked, the
/// station sent a packet, why the PDU was disregarded, and where the
/// session is after it -- none where it ended.
type Cell = (Event, Outcome, Option<Where>);

/// A cell for `event`.
const fn cell(
    event: Event,
    (open, asked, sent): (bool, bool, bool),
    disregard: Option<Disregard>,
    next: Option<Where>,
) -> Cell {
    (
        event,
        Outcome {
            open,
            asked,
            sent,
            disregard,
        },
        next,
    )
}

/// A disregard for a held failure.
const HELD: Option<Disregard> = Some(Disregard::Held);

/// A disregard for a response to no request outstanding.
const UNEXPECTED: Option<Disregard> = Some(Disregard::Unexpected);

/// Nothing done: closed, nothing asked, nothing sent.
const QUIET: (bool, bool, bool) = (false, false, false);

/// Closed, the station sent a packet.
const CLOSED_SENT: (bool, bool, bool) = (false, false, true);

/// Open, nothing asked, nothing sent.
const OPEN: (bool, bool, bool) = (true, false, false);

/// Open, the station sent a packet.
const OPEN_SENT: (bool, bool, bool) = (true, false, true);

/// A held failure: only its deadline and a Disconnect move it, and the
/// link lost ends it; a Start, a Logoff and a response are disregarded.
const HELD_ROW: [Cell; 10] = [
    cell(Event::Start, QUIET, HELD, Some(Where::Held)),
    cell(Event::Logoff, QUIET, HELD, Some(Where::Held)),
    cell(Event::Identity, QUIET, HELD, Some(Where::Held)),
    cell(Event::Accept, QUIET, None, Some(Where::Held)),
    cell(Event::StaleAccept, QUIET, None, Some(Where::Held)),
    cell(
        Event::Deadline,
        CLOSED_SENT,
        None,
        Some(Where::AskingStation),
    ),
    cell(
        Event::Disconnect,
        CLOSED_SENT,
        None,
        Some(Where::AskingStation),
    ),
    cell(Event::Reauthenticate, QUIET, None, Some(Where::Held)),
    cell(Event::LinkDown, QUIET, None, None),
    cell(Event::Seen, QUIET, None, Some(Where::Held)),
];

/// A session asking its station: its identity goes to the server, no
/// Accept opens it.
const ASKING_STATION_ROW: [Cell; 10] = [
    cell(Event::Start, CLOSED_SENT, None, Some(Where::AskingStation)),
    cell(Event::Logoff, QUIET, None, None),
    cell(
        Event::Identity,
        (false, true, false),
        None,
        Some(Where::AskingServer),
    ),
    cell(Event::Accept, QUIET, None, Some(Where::AskingStation)),
    cell(Event::StaleAccept, QUIET, None, Some(Where::AskingStation)),
    cell(
        Event::Deadline,
        CLOSED_SENT,
        None,
        Some(Where::AskingStation),
    ),
    cell(
        Event::Disconnect,
        CLOSED_SENT,
        None,
        Some(Where::AskingStation),
    ),
    cell(
        Event::Reauthenticate,
        QUIET,
        None,
        Some(Where::AskingStation),
    ),
    cell(Event::LinkDown, QUIET, None, None),
    cell(Event::Seen, QUIET, None, Some(Where::AskingStation)),
];

/// A session asking the server: its own attempt's Accept alone opens the
/// port; the server's time passing fails it and holds it.
const ASKING_SERVER_ROW: [Cell; 10] = [
    cell(Event::Start, CLOSED_SENT, None, Some(Where::AskingStation)),
    cell(Event::Logoff, QUIET, None, None),
    cell(
        Event::Identity,
        QUIET,
        UNEXPECTED,
        Some(Where::AskingServer),
    ),
    cell(Event::Accept, OPEN_SENT, None, Some(Where::Admitted)),
    cell(Event::StaleAccept, QUIET, None, Some(Where::AskingServer)),
    cell(Event::Deadline, CLOSED_SENT, None, Some(Where::Held)),
    cell(
        Event::Disconnect,
        CLOSED_SENT,
        None,
        Some(Where::AskingStation),
    ),
    cell(
        Event::Reauthenticate,
        QUIET,
        None,
        Some(Where::AskingServer),
    ),
    cell(Event::LinkDown, QUIET, None, None),
    cell(Event::Seen, QUIET, None, Some(Where::AskingServer)),
];

/// An admitted station: a Logoff, a Disconnect and the link close the
/// port; a Start, its deadline and a reauthentication asked keep it open
/// while the station is asked again.
const ADMITTED_ROW: [Cell; 10] = [
    cell(Event::Start, OPEN_SENT, None, Some(Where::Reauthenticating)),
    cell(Event::Logoff, QUIET, None, None),
    cell(Event::Identity, OPEN, UNEXPECTED, Some(Where::Admitted)),
    cell(Event::Accept, OPEN, None, Some(Where::Admitted)),
    cell(Event::StaleAccept, OPEN, None, Some(Where::Admitted)),
    cell(
        Event::Deadline,
        OPEN_SENT,
        None,
        Some(Where::Reauthenticating),
    ),
    cell(
        Event::Disconnect,
        CLOSED_SENT,
        None,
        Some(Where::AskingStation),
    ),
    cell(
        Event::Reauthenticate,
        OPEN_SENT,
        None,
        Some(Where::Reauthenticating),
    ),
    cell(Event::LinkDown, QUIET, None, None),
    cell(Event::Seen, OPEN, None, Some(Where::Admitted)),
];

/// An admitted station asked again: open throughout, its identity goes to
/// the server again.
const REAUTHENTICATING_ROW: [Cell; 10] = [
    cell(Event::Start, OPEN_SENT, None, Some(Where::Reauthenticating)),
    cell(Event::Logoff, QUIET, None, None),
    cell(
        Event::Identity,
        (true, true, false),
        None,
        Some(Where::Rechecking),
    ),
    cell(Event::Accept, OPEN, None, Some(Where::Reauthenticating)),
    cell(
        Event::StaleAccept,
        OPEN,
        None,
        Some(Where::Reauthenticating),
    ),
    cell(
        Event::Deadline,
        OPEN_SENT,
        None,
        Some(Where::Reauthenticating),
    ),
    cell(
        Event::Disconnect,
        CLOSED_SENT,
        None,
        Some(Where::AskingStation),
    ),
    cell(
        Event::Reauthenticate,
        OPEN_SENT,
        None,
        Some(Where::Reauthenticating),
    ),
    cell(Event::LinkDown, QUIET, None, None),
    cell(Event::Seen, OPEN, None, Some(Where::Reauthenticating)),
];

/// An admitted station whose server is asked again: its Accept admits it
/// anew; the server's time passing keeps it.
const RECHECKING_ROW: [Cell; 10] = [
    cell(Event::Start, OPEN_SENT, None, Some(Where::Reauthenticating)),
    cell(Event::Logoff, QUIET, None, None),
    cell(Event::Identity, OPEN, UNEXPECTED, Some(Where::Rechecking)),
    cell(Event::Accept, OPEN_SENT, None, Some(Where::Admitted)),
    cell(Event::StaleAccept, OPEN, None, Some(Where::Rechecking)),
    cell(Event::Deadline, OPEN, None, Some(Where::Kept)),
    cell(
        Event::Disconnect,
        CLOSED_SENT,
        None,
        Some(Where::AskingStation),
    ),
    cell(
        Event::Reauthenticate,
        OPEN_SENT,
        None,
        Some(Where::Reauthenticating),
    ),
    cell(Event::LinkDown, QUIET, None, None),
    cell(Event::Seen, OPEN, None, Some(Where::Rechecking)),
];

/// A station kept while the server was lost: as an admitted one, asked
/// again after the hold.
const KEPT_ROW: [Cell; 10] = [
    cell(Event::Start, OPEN_SENT, None, Some(Where::Reauthenticating)),
    cell(Event::Logoff, QUIET, None, None),
    cell(Event::Identity, OPEN, UNEXPECTED, Some(Where::Kept)),
    cell(Event::Accept, OPEN, None, Some(Where::Kept)),
    cell(Event::StaleAccept, OPEN, None, Some(Where::Kept)),
    cell(
        Event::Deadline,
        OPEN_SENT,
        None,
        Some(Where::Reauthenticating),
    ),
    cell(
        Event::Disconnect,
        CLOSED_SENT,
        None,
        Some(Where::AskingStation),
    ),
    cell(
        Event::Reauthenticate,
        OPEN_SENT,
        None,
        Some(Where::Reauthenticating),
    ),
    cell(Event::LinkDown, QUIET, None, None),
    cell(Event::Seen, OPEN, None, Some(Where::Kept)),
];

/// The row of `place`.
fn table(place: Where) -> &'static [Cell; 10] {
    match place {
        Where::Held => &HELD_ROW,
        Where::AskingStation => &ASKING_STATION_ROW,
        Where::AskingServer => &ASKING_SERVER_ROW,
        Where::Admitted => &ADMITTED_ROW,
        Where::Reauthenticating => &REAUTHENTICATING_ROW,
        Where::Rechecking => &RECHECKING_ROW,
        Where::Kept => &KEPT_ROW,
    }
}

/// Each event told a session in `place` does what its row says.
fn row(place: Where) {
    for &(event, expected, _) in table(place) {
        assert_eq!(
            Run::placed(place).apply(event),
            expected,
            "{place:?} told {event:?}"
        );
    }
}

/// Verifies: REQ-NET-818. Technique: state-transition. Oracle: specification.
/// Every event told a held failure (§7a rule 11, a critical state
/// machine): only its deadline and a Disconnect move it on.
#[test]
fn a_held_failure_answers_every_event_as_decided() {
    row(Where::Held);
}

/// Verifies: REQ-NET-812. Technique: state-transition. Oracle: specification.
/// Every event told a session asking its station: no Accept opens it.
#[test]
fn a_session_asking_its_station_answers_every_event_as_decided() {
    row(Where::AskingStation);
}

/// Verifies: REQ-NET-812, REQ-NET-828. Technique: state-transition. Oracle: specification.
/// Every event told a session asking the server: its own attempt's Accept
/// alone opens the port.
#[test]
fn a_session_asking_the_server_answers_every_event_as_decided() {
    row(Where::AskingServer);
}

/// Verifies: REQ-NET-815. Technique: state-transition. Oracle: specification.
/// Every event told an admitted station: a Logoff, a Disconnect and the
/// link close the port.
#[test]
fn an_admitted_station_answers_every_event_as_decided() {
    row(Where::Admitted);
}

/// Verifies: REQ-NET-815, REQ-NET-820. Technique: state-transition. Oracle: specification.
/// Every event told an admitted station asked again: the port open
/// throughout but for a closure.
#[test]
fn a_reauthenticating_station_answers_every_event_as_decided() {
    row(Where::Reauthenticating);
}

/// Verifies: REQ-NET-812, REQ-NET-816. Technique: state-transition. Oracle: specification.
/// Every event told an admitted station whose server is asked again: the
/// server's time passing keeps it.
#[test]
fn a_rechecked_station_answers_every_event_as_decided() {
    row(Where::Rechecking);
}

/// Verifies: REQ-NET-816. Technique: state-transition. Oracle: specification.
/// Every event told a station kept while the server was lost.
#[test]
fn a_kept_station_answers_every_event_as_decided() {
    row(Where::Kept);
}

/// Verifies: REQ-NET-812, REQ-NET-815, REQ-NET-816, REQ-NET-818, REQ-NET-829. Technique: state-transition. Oracle: specification.
/// Every pair of consecutive transitions (§7a rule 11): each event that
/// leaves a session in a place of the table, followed by each event that
/// place's row decides, does what that row says.
#[test]
fn every_pair_of_transitions_does_what_the_table_says() {
    for place in PLACES {
        for &(first, _, next) in table(place) {
            let Some(next) = next else {
                continue;
            };
            for &(second, expected, _) in table(next) {
                let mut run = Run::placed(place);
                run.apply(first);
                assert_eq!(
                    run.apply(second),
                    expected,
                    "{place:?} told {first:?}, then {second:?} in {next:?}"
                );
            }
        }
    }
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
        1 => (0..4_usize, 0..12_u64, 0..5_u8)
            .prop_map(|(station, attempt, answer)| Step::Answer(station, attempt, answer)),
        3 => (0..4_usize, 0..5_u8).prop_map(|(station, answer)| Step::Verdict(station, answer)),
        2 => any::<u16>().prop_map(Step::Later),
        1 => any::<bool>().prop_map(Step::Link),
        1 => (0..4_usize, any::<bool>())
            .prop_map(|(station, disconnect)| Step::Asked(station, disconnect)),
        1 => (0..4_usize).prop_map(Step::Seen),
    ]
}

/// The server's answer of `kind`, for a run.
fn answer(kind: u8) -> Answer {
    match kind {
        0 => Answer::Challenge(challenge(5)),
        1 => Answer::Accept {
            eap: None,
            lifetime: Lifetime::Configured,
        },
        2 => Answer::Accept {
            eap: None,
            lifetime: Lifetime::End(Duration::ZERO),
        },
        3 => Answer::Reject { eap: None },
        _ => Answer::Unreachable,
    }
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

    /// Verifies: REQ-NET-812, REQ-NET-817, REQ-NET-822. Technique: property. Oracle: invariant.
    /// Properties of every run: the port opens to a station only in the
    /// step that hands it an Accept of the attempt the server was asked
    /// for it and that has not ended; it holds no more sessions than its
    /// bound; it never asks to be woken before now; every PDU it sends is
    /// EAP a frame carries; and every attempt asked ends in exactly one of
    /// Authorised, Failed and Withdraw -- the link lost at the run's end
    /// ends every one still open.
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
        ledger.check(&port.step(now, Input::Enabled), now, None);
        for step in steps {
            let before: Vec<bool> = STATIONS.iter().map(|station| port.authorised(*station)).collect();
            let mut accepted = None;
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
                    if matches!(answer, Answer::Accept { .. }) {
                        accepted = Some((STATIONS[at], Attempt(attempt)));
                    }
                    port.step(now, Input::Answered { station: STATIONS[at], attempt: Attempt(attempt), answer })
                }
                Step::Verdict(at, kind) => {
                    let attempt = attempts.get(&STATIONS[at]).copied().unwrap_or(Attempt(0));
                    let answer = answer(kind);
                    if matches!(answer, Answer::Accept { .. }) {
                        accepted = Some((STATIONS[at], attempt));
                    }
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
