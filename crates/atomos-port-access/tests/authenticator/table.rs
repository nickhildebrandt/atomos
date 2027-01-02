// SPDX-License-Identifier: Apache-2.0

//! The authenticator's table of states and events (section 7a rule 11, a
//! critical state machine): each place a session of `SUPPLICANT` is in,
//! reached by the table's own events, told every event, and every pair of
//! consecutive transitions -- each cell's outcome from IEEE 802.1X-2020
//! Figure 8-7, RFC 4137's pass-through authenticator and decision 0433,
//! as the parent module's tests take theirs.

use std::time::Duration;

use atomos_port_access::authenticator::{
    Answer, Attempt, Configuration, Disregard, Input, Lifetime, Port,
};
use atomos_port_access::eap::{self, Code};
use atomos_port_access::eapol::Kind;

use super::{SUPPLICANT, asked, disregarded, heard, outcome, pdu, response, sent, wake};

/// Where a session is, for the table of states and events, by the default
/// configuration's `retryMax` of two: each place of an authentication
/// under way is in its first attempt or, `Last`, in the last an EAPOL-Start
/// may begin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Where {
    /// A failure held.
    Held,
    /// The station asked, not admitted.
    AskingStation,
    /// The station asked, not admitted, in the last attempt.
    AskingStationLast,
    /// The server asked, not admitted.
    AskingServer,
    /// The server asked, not admitted, in the last attempt.
    AskingServerLast,
    /// Admitted.
    Admitted,
    /// Admitted, and the station asked again.
    Reauthenticating,
    /// Admitted, and the station asked again, in the last attempt.
    ReauthenticatingLast,
    /// Admitted, and the server asked again.
    Rechecking,
    /// Admitted, and the server asked again, in the last attempt.
    RecheckingLast,
    /// Admitted, kept while the server was lost.
    Kept,
    /// Admitted, its reauthentication ended by a Start past the last
    /// attempt: quiet until the next is due.
    Quiet,
}

/// Every place of the table.
const PLACES: [Where; 12] = [
    Where::Held,
    Where::AskingStation,
    Where::AskingStationLast,
    Where::AskingServer,
    Where::AskingServerLast,
    Where::Admitted,
    Where::Reauthenticating,
    Where::ReauthenticatingLast,
    Where::Rechecking,
    Where::RecheckingLast,
    Where::Kept,
    Where::Quiet,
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
    /// An Accept of the attempt asked last, carrying the server's Success.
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
            Where::AskingStationLast => &[Start, Start],
            Where::AskingServer => &[Start, Identity],
            Where::AskingServerLast => &[Start, Start, Identity],
            Where::Admitted => &[Start, Identity, Accept],
            Where::Reauthenticating => &[Start, Identity, Accept, Reauthenticate],
            Where::ReauthenticatingLast => &[Start, Identity, Accept, Reauthenticate, Start],
            Where::Rechecking => &[Start, Identity, Accept, Reauthenticate, Identity],
            Where::RecheckingLast => &[Start, Identity, Accept, Reauthenticate, Start, Identity],
            Where::Kept => &[Start, Identity, Accept, Reauthenticate, Identity, Deadline],
            Where::Quiet => &[Start, Identity, Accept, Reauthenticate, Start, Start],
        };
        let mut run = Self::new();
        for event in path {
            run.apply(*event);
        }
        run
    }

    /// `event` told the port.
    fn apply(&mut self, event: Event) -> Outcome {
        let identifier = self.identifier;
        let accept = |attempt| Input::Answered {
            station: SUPPLICANT,
            attempt,
            answer: Answer::Accept {
                eap: Some(outcome(Code::Success, identifier)),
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
/// Accept opens it, and a Start begins its last attempt.
const ASKING_STATION_ROW: [Cell; 10] = [
    cell(
        Event::Start,
        CLOSED_SENT,
        None,
        Some(Where::AskingStationLast),
    ),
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
/// port, its Success passed on; the server's time passing fails it and
/// holds it, the station sent nothing.
const ASKING_SERVER_ROW: [Cell; 10] = [
    cell(
        Event::Start,
        CLOSED_SENT,
        None,
        Some(Where::AskingStationLast),
    ),
    cell(Event::Logoff, QUIET, None, None),
    cell(
        Event::Identity,
        QUIET,
        UNEXPECTED,
        Some(Where::AskingServer),
    ),
    cell(Event::Accept, OPEN_SENT, None, Some(Where::Admitted)),
    cell(Event::StaleAccept, QUIET, None, Some(Where::AskingServer)),
    cell(Event::Deadline, QUIET, None, Some(Where::Held)),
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
/// the server again, and a Start begins its last attempt.
const REAUTHENTICATING_ROW: [Cell; 10] = [
    cell(
        Event::Start,
        OPEN_SENT,
        None,
        Some(Where::ReauthenticatingLast),
    ),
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
    cell(
        Event::Start,
        OPEN_SENT,
        None,
        Some(Where::ReauthenticatingLast),
    ),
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

/// A session asking its station in its last attempt: a Start or a Logoff
/// ends it unauthenticated and holds it, the station sent nothing (IEEE
/// 802.1X-2020 Figure 8-7); all else as in its first.
const ASKING_STATION_LAST_ROW: [Cell; 10] = [
    cell(Event::Start, QUIET, None, Some(Where::Held)),
    cell(Event::Logoff, QUIET, None, Some(Where::Held)),
    cell(
        Event::Identity,
        (false, true, false),
        None,
        Some(Where::AskingServerLast),
    ),
    cell(Event::Accept, QUIET, None, Some(Where::AskingStationLast)),
    cell(
        Event::StaleAccept,
        QUIET,
        None,
        Some(Where::AskingStationLast),
    ),
    cell(
        Event::Deadline,
        CLOSED_SENT,
        None,
        Some(Where::AskingStationLast),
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
        Some(Where::AskingStationLast),
    ),
    cell(Event::LinkDown, QUIET, None, None),
    cell(Event::Seen, QUIET, None, Some(Where::AskingStationLast)),
];

/// A session asking the server in its last attempt: a Start or a Logoff
/// ends it unauthenticated and holds it; all else as in its first.
const ASKING_SERVER_LAST_ROW: [Cell; 10] = [
    cell(Event::Start, QUIET, None, Some(Where::Held)),
    cell(Event::Logoff, QUIET, None, Some(Where::Held)),
    cell(
        Event::Identity,
        QUIET,
        UNEXPECTED,
        Some(Where::AskingServerLast),
    ),
    cell(Event::Accept, OPEN_SENT, None, Some(Where::Admitted)),
    cell(
        Event::StaleAccept,
        QUIET,
        None,
        Some(Where::AskingServerLast),
    ),
    cell(Event::Deadline, QUIET, None, Some(Where::Held)),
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
        Some(Where::AskingServerLast),
    ),
    cell(Event::LinkDown, QUIET, None, None),
    cell(Event::Seen, QUIET, None, Some(Where::AskingServerLast)),
];

/// An admitted station asked again in the last attempt, within its
/// lifetime: a Start ends the reauthentication and the session stays
/// open and quiet, a Logoff ends the session unheld (decision 0433's note
/// of 2027-01-01, departing from Figure 8-7); the server's own request to
/// reauthenticate begins a new one.
const REAUTHENTICATING_LAST_ROW: [Cell; 10] = [
    cell(Event::Start, OPEN, None, Some(Where::Quiet)),
    cell(Event::Logoff, QUIET, None, None),
    cell(
        Event::Identity,
        (true, true, false),
        None,
        Some(Where::RecheckingLast),
    ),
    cell(Event::Accept, OPEN, None, Some(Where::ReauthenticatingLast)),
    cell(
        Event::StaleAccept,
        OPEN,
        None,
        Some(Where::ReauthenticatingLast),
    ),
    cell(
        Event::Deadline,
        OPEN_SENT,
        None,
        Some(Where::ReauthenticatingLast),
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
    cell(Event::Seen, OPEN, None, Some(Where::ReauthenticatingLast)),
];

/// An admitted station whose server is asked again in the last attempt,
/// within its lifetime: a Start ends the reauthentication, the request to
/// the server dropped, and the session stays open and quiet; a Logoff
/// ends the session unheld; all else as in its first.
const RECHECKING_LAST_ROW: [Cell; 10] = [
    cell(Event::Start, OPEN, None, Some(Where::Quiet)),
    cell(Event::Logoff, QUIET, None, None),
    cell(
        Event::Identity,
        OPEN,
        UNEXPECTED,
        Some(Where::RecheckingLast),
    ),
    cell(Event::Accept, OPEN_SENT, None, Some(Where::Admitted)),
    cell(Event::StaleAccept, OPEN, None, Some(Where::RecheckingLast)),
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
    cell(Event::Seen, OPEN, None, Some(Where::RecheckingLast)),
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

/// An admitted station whose reauthentication a Start ended past its last
/// attempt: open, its Starts disregarded as quiet and its responses as
/// unexpected, until its deadline or the server's own request begins a
/// new reauthentication; a Logoff, a Disconnect and the link end it as
/// an admitted one's.
const QUIET_ROW: [Cell; 10] = [
    cell(
        Event::Start,
        OPEN,
        Some(Disregard::Quiet),
        Some(Where::Quiet),
    ),
    cell(Event::Logoff, QUIET, None, None),
    cell(Event::Identity, OPEN, UNEXPECTED, Some(Where::Quiet)),
    cell(Event::Accept, OPEN, None, Some(Where::Quiet)),
    cell(Event::StaleAccept, OPEN, None, Some(Where::Quiet)),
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
    cell(Event::Seen, OPEN, None, Some(Where::Quiet)),
];

/// The row of `place`.
fn table(place: Where) -> &'static [Cell; 10] {
    match place {
        Where::Held => &HELD_ROW,
        Where::AskingStation => &ASKING_STATION_ROW,
        Where::AskingStationLast => &ASKING_STATION_LAST_ROW,
        Where::AskingServer => &ASKING_SERVER_ROW,
        Where::AskingServerLast => &ASKING_SERVER_LAST_ROW,
        Where::Admitted => &ADMITTED_ROW,
        Where::Reauthenticating => &REAUTHENTICATING_ROW,
        Where::ReauthenticatingLast => &REAUTHENTICATING_LAST_ROW,
        Where::Rechecking => &RECHECKING_ROW,
        Where::RecheckingLast => &RECHECKING_LAST_ROW,
        Where::Kept => &KEPT_ROW,
        Where::Quiet => &QUIET_ROW,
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

/// Verifies: REQ-NET-885. Technique: state-transition. Oracle: specification.
/// Every event told a session asking its station in its last attempt: a
/// Start ends it unauthenticated, held.
#[test]
fn a_session_asking_its_station_in_its_last_attempt_answers_every_event_as_decided() {
    row(Where::AskingStationLast);
}

/// Verifies: REQ-NET-885, REQ-NET-886. Technique: state-transition. Oracle: specification.
/// Every event told a session asking the server in its last attempt.
#[test]
fn a_session_asking_the_server_in_its_last_attempt_answers_every_event_as_decided() {
    row(Where::AskingServerLast);
}

/// Verifies: REQ-NET-885, REQ-NET-815. Technique: state-transition. Oracle: specification.
/// Every event told an admitted station asked again in the last attempt:
/// a Start ends the reauthentication, the port open and quiet.
#[test]
fn a_reauthenticating_station_in_its_last_attempt_answers_every_event_as_decided() {
    row(Where::ReauthenticatingLast);
}

/// Verifies: REQ-NET-885, REQ-NET-815. Technique: state-transition. Oracle: specification.
/// Every event told an admitted station quiet after a Start past its last
/// attempt: its Starts disregarded, its deadline reauthenticating it.
#[test]
fn a_quiet_station_answers_every_event_as_decided() {
    row(Where::Quiet);
}

/// Verifies: REQ-NET-885, REQ-NET-816. Technique: state-transition. Oracle: specification.
/// Every event told an admitted station whose server is asked again in the
/// last attempt.
#[test]
fn a_rechecked_station_in_its_last_attempt_answers_every_event_as_decided() {
    row(Where::RecheckingLast);
}

/// Verifies: REQ-NET-812, REQ-NET-815, REQ-NET-816, REQ-NET-818, REQ-NET-829, REQ-NET-885. Technique: state-transition. Oracle: specification.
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
