// SPDX-License-Identifier: Apache-2.0

//! A model of RFC 9113 section 5.1's stream states and section 6.9's
//! windows, held against a server fed random frames by a client and
//! answered by a random caller (§7, model-based property tests; the study
//! httpcore, section 4, item 3). After every step the invariants hold:
//! the streams open and held never pass the limit (Rapid Reset,
//! `MadeYouReset`); no event comes for a stream whose sending the model
//! closed before the step; content comes only on a stream the model holds
//! open for it, never more than its window and the connection's allowed;
//! the windows the server grants, read off its `WINDOW_UPDATE` frames, never
//! open past what it announced (a window granted twice would); a malformed
//! request's content never handed out; a window
//! never passes 2^31-1; the receive buffer never takes more than a frame
//! and its head; the streams kept and the resets remembered stay within
//! their bounds, and nothing waits once transmitted; and the connection,
//! once ended, gives nothing more.

use std::collections::BTreeMap;

use atomos_http::Scheme;
use atomos_http::http2::{Content, Event, Limits, Server, StreamId};
use proptest::prelude::*;

use crate::support::{
    data, frames, headers, increments, opening, ping, priority, request_fields, reset, response_of,
    settings, window_update,
};

/// The limits the model holds the server to.
const LIMITS: Limits = Limits {
    streams: 3,
    field_list: 4 << 10,
    field_table: 4 << 10,
    frame: 16 << 10,
    stream_window: 4 << 10,
    connection_window: 16 << 10,
    continuations: 2,
    resets: 20,
    pings: 20,
    settings: 20,
    futile: 20,
    requests: 40,
    interim: 2,
    output: 64 << 10,
};

/// One step: a frame the client sends, or what the server's caller does.
#[derive(Debug, Clone)]
enum Step {
    /// A request on the next stream, its content following unless `end`;
    /// malformed, a field's name in capitals, where `malformed`.
    Open {
        end: bool,
        length: Option<u8>,
        malformed: bool,
    },
    /// Content on the `pick`th stream the model knows.
    Data { pick: usize, length: u16, end: bool },
    /// Trailers on it.
    Trailers { pick: usize },
    /// The client resets it.
    Reset { pick: usize },
    /// A `WINDOW_UPDATE` on it, or on the connection.
    Window { pick: Option<usize>, increment: u32 },
    /// A PRIORITY on it.
    Priority { pick: usize, itself: bool },
    /// A PING.
    Ping,
    /// A new initial window.
    Settings { window: u16 },
    /// The caller answers it whole.
    Respond { pick: usize },
    /// The caller lets its work go.
    Abandon { pick: usize },
    /// A new span.
    Span,
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
    let step = prop_oneof![
        3 => (any::<bool>(), proptest::option::of(0_u8..=40), proptest::bool::weighted(0.2)).prop_map(|(end, length, malformed)| Step::Open { end, length, malformed }),
        4 => (0_usize..8, 0_u16..3000, any::<bool>()).prop_map(|(pick, length, end)| Step::Data { pick, length, end }),
        1 => (0_usize..8).prop_map(|pick| Step::Trailers { pick }),
        2 => (0_usize..8).prop_map(|pick| Step::Reset { pick }),
        2 => (proptest::option::of(0_usize..8), prop_oneof![Just(0_u32), 1_u32..70_000, Just(0x7fff_ffff)])
            .prop_map(|(pick, increment)| Step::Window { pick, increment }),
        1 => (0_usize..8, any::<bool>()).prop_map(|(pick, itself)| Step::Priority { pick, itself }),
        1 => Just(Step::Ping),
        1 => (0_u16..u16::MAX).prop_map(|window| Step::Settings { window }),
        3 => (0_usize..8).prop_map(|pick| Step::Respond { pick }),
        2 => (0_usize..8).prop_map(|pick| Step::Abandon { pick }),
        1 => Just(Step::Span),
    ];
    proptest::collection::vec(step, 1..60)
}

/// What the model knows of a stream, from the server's side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Known {
    /// Its identifier, as the server's event gave it.
    id: StreamId,
    /// Whether the client may still send on it, as far as the server took
    /// it: its head delivered and no end or reset since.
    receiving: bool,
    /// Whether the server delivered its head.
    delivered: bool,
}

/// The windows as the client sees them: what it may still send on each
/// stream and on the connection, its DATA taken off and the server's
/// `WINDOW_UPDATE` frames added.
#[derive(Debug, Default)]
struct Windows {
    streams: BTreeMap<u32, i64>,
    connection: i64,
    /// Whether the server granted the connection anything yet: before, the
    /// connection's window is RFC 9113's 65,535 however small the target.
    granted: bool,
}

impl Windows {
    /// The server's `WINDOW_UPDATE` frames among `written`, added.
    fn grant(&mut self, written: &[u8]) {
        for (stream, increment) in increments(&frames(written)) {
            if stream == 0 {
                self.connection += i64::from(increment);
                self.granted = true;
            } else {
                *self.streams.entry(stream).or_default() += i64::from(increment);
            }
        }
    }

    /// Whether no window is open past what the server announced.
    fn within(&self) -> bool {
        let connection = if self.granted {
            i64::from(LIMITS.connection_window)
        } else {
            i64::from(LIMITS.connection_window).max(65_535)
        };
        self.connection <= connection
            && self
                .streams
                .values()
                .all(|&window| window <= i64::from(LIMITS.stream_window))
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    #[test]
    fn a_server_holds_rfc_9113_s_states_and_its_limits_under_any_frames(steps in steps()) {
        let mut server = Server::new(Scheme::Https, LIMITS);
        let mut next = 1_u32;
        let mut known: BTreeMap<u32, Known> = BTreeMap::new();
        let mut ended = false;
        let mut sent = Vec::new();
        server.transmit(&mut sent);
        let mut windows = Windows { connection: 65_535, ..Windows::default() };
        windows.grant(&sent);
        let mut feed = opening();
        for step in steps {
            let ids: Vec<u32> = known.keys().copied().collect();
            let pick = |index: usize| ids.get(index % ids.len().max(1)).copied().unwrap_or(1);
            let mut caller = None;
            match step {
                Step::Open { end, length, malformed } => {
                    let mut fields = request_fields("POST", "/");
                    if malformed {
                        fields.push(("X-Bad", "1"));
                    }
                    let length_text = length.map(|length| length.to_string());
                    if let Some(length) = &length_text {
                        fields.push(("content-length", length.as_str()));
                    }
                    feed.extend(headers(next, &fields, end));
                    windows.streams.insert(next, i64::from(LIMITS.stream_window));
                    next += 2;
                }
                Step::Data { pick: index, length, end } => {
                    let stream = pick(index);
                    feed.extend(data(stream, &vec![b'd'; usize::from(length)], end));
                    *windows.streams.entry(stream).or_default() -= i64::from(length);
                    windows.connection -= i64::from(length);
                }
                Step::Trailers { pick: index } => {
                    feed.extend(headers(pick(index), &[("x-sum", "1")], true));
                }
                Step::Reset { pick: index } => feed.extend(reset(pick(index), 8)),
                Step::Window { pick: index, increment } => {
                    feed.extend(window_update(index.map_or(0, pick), increment));
                }
                Step::Priority { pick: index, itself } => {
                    let stream = pick(index);
                    feed.extend(priority(stream, if itself { stream } else { stream + 2 }));
                }
                Step::Ping => feed.extend(ping(0, [9; 8])),
                Step::Settings { window } => feed.extend(settings(&[(4, u32::from(window))])),
                Step::Respond { pick: index } => caller = Some((true, pick(index))),
                Step::Abandon { pick: index } => caller = Some((false, pick(index))),
                Step::Span => server.next_span(),
            }
            // The caller acts on a stream whose head it was given.
            if let Some((respond, stream)) = caller
                && let Some(entry) = known.get(&stream)
                && entry.delivered
            {
                if respond {
                    let _ = server.respond(entry.id, &response_of(200), Content::Empty);
                } else {
                    server.abandon(entry.id);
                }
            }
            // Bytes go in as the buffer takes them; events are judged.
            let mut rest = &feed[..];
            loop {
                let taken = server.receive(rest);
                prop_assert!(taken <= LIMITS.frame as usize + 9);
                rest = &rest[taken..];
                while let Some(event) = server.event() {
                    prop_assert!(!ended, "an event after the end");
                    match event {
                        Event::Head { stream, end, .. } => {
                            let number = stream.value();
                            prop_assert!(!known.get(&number).is_some_and(|entry| entry.delivered), "a second head on {number}");
                            known.insert(number, Known { id: stream, receiving: !end, delivered: true });
                        }
                        Event::Data { stream, data, end } => {
                            let number = stream.value();
                            let entry = known.get_mut(&number);
                            prop_assert!(entry.as_ref().is_some_and(|entry| entry.receiving), "content on {number}, not open for it");
                            // The one DATA frame of the step was within both
                            // windows, or the server would have refused it.
                            prop_assert!(windows.streams.get(&number).is_some_and(|&window| window >= 0), "content on {number} past its window");
                            prop_assert!(windows.connection >= 0, "content past the connection's window");
                            if let Some(entry) = entry {
                                entry.receiving = !end;
                            }
                            let length = data.len();
                            server.consume(stream, length);
                        }
                        Event::Trailers { stream, .. } => {
                            let number = stream.value();
                            let entry = known.get_mut(&number);
                            prop_assert!(entry.as_ref().is_some_and(|entry| entry.receiving), "trailers on {number}, not open for them");
                            if let Some(entry) = entry {
                                entry.receiving = false;
                            }
                        }
                        Event::Reset { stream, .. } => {
                            if let Some(entry) = known.get_mut(&stream.value()) {
                                entry.receiving = false;
                            }
                        }
                        Event::Malformed { stream, .. } => {
                            // Handed out to be answered: its content never
                            // comes.
                            let number = stream.value();
                            prop_assert!(!known.get(&number).is_some_and(|entry| entry.delivered), "a malformed head on {number}, open");
                            known.insert(number, Known { id: stream, receiving: false, delivered: true });
                        }
                        Event::Ended(_) => ended = true,
                        Event::Window { .. } | Event::GoAway { .. } | Event::Interim { .. } => {}
                    }
                }
                if taken == 0 || rest.is_empty() {
                    break;
                }
            }
            feed.clear();
            prop_assert!(server.held() <= LIMITS.streams as usize, "{} held", server.held());
            for entry in known.values() {
                prop_assert!(server.capacity(entry.id) <= 0x7fff_ffff);
            }
            let footprint = server.footprint();
            prop_assert!(footprint.streams <= LIMITS.streams as usize, "{footprint:?}");
            prop_assert!(footprint.resets <= (LIMITS.streams as usize * 2).max(50), "{footprint:?}");
            prop_assert!(footprint.input <= LIMITS.frame as usize + 9, "{footprint:?}");
            let mut out = Vec::new();
            server.transmit(&mut out);
            prop_assert_eq!(server.footprint().output, 0);
            windows.grant(&out);
            prop_assert!(ended || windows.within(), "a window opened past its announcement: {windows:?}");
            if ended {
                prop_assert!(server.ended());
                prop_assert!(server.event().is_none());
                break;
            }
        }
    }
}
