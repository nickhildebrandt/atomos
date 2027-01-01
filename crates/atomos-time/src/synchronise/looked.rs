// SPDX-License-Identifier: Apache-2.0

//! The daily look at the project's resolvers (decision 0392, REQ-TIME-287,
//! REQ-TIME-288): on a machine that asks every name of the project's
//! resolvers over TLS -- a client of a router, whose configuration names
//! them (`names_over_tls`) -- the synchroniser looks once a day at each
//! one's front, the handshake alone and no question asked
//! ([`lookup::look`]), and says what a network lives through when its
//! router was not updated for ninety days: from thirty days before the
//! earlier of the router's own certificate's end and its issuing
//! intermediate's, daily at warning, the two days and that the router
//! needs an update; once either ended, daily at critical, that no name is
//! answered over TLS until it is. A key exchange whose server's name could
//! not be asked because a resolver's certificate ended says the same why
//! (`Synchroniser::unnamed`), once a day for each resolver.
//!
//! The look runs as the synchroniser starts, at once again when the clock
//! is set since, and a day after each look, on a thread of its own, as a key exchange does. While
//! the clock is not set no day is claimed that the floor alone does not
//! prove -- the image's date, or the latest time the machine vouches for,
//! before which no clock of it can be ([`Judged`]): an end before the
//! floor is an end, a warning ahead of one waits for the clock.
//!
//! **Where the last good look is kept.** In the process's memory alone
//! (`Looks`): the synchroniser keeps no state of its own across a
//! restart -- its status record lies in `/run`, which the boot ends, and
//! the one file it writes that outlives a boot, systemd-timesyncd's clock
//! file ([`crate::saved::FILE`]), holds the time saved and nothing else. A
//! restart forgets the days its last good look saw, and a front that closes
//! before its handshake after a restart -- as a router's front does once
//! its certificate is out of its time -- is said as not answered, never as
//! ended: an end is said only of a certificate seen (block 04-namesafterend
//! keeps the last good look across a restart).
//!
//! **Until atomos's own resolver stands.** The look belongs to the
//! machine's resolver, which asks those fronts for every name: block
//! 01-dnsservice2's resolver takes it over once it stands, and this module
//! goes. Until then the synchroniser runs it, the one process of every
//! machine that holds the project's resolvers, their names and the root
//! they are proven by already.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use atomos_cryptography::tls::Ends;
use atomos_journal::message::time::{
    PROJECT_RESOLVER_CERTIFICATE_ENDED, PROJECT_RESOLVER_CERTIFICATE_ENDING,
    PROJECT_RESOLVER_UNANSWERED,
};
use atomos_journal::{Journal, Priority};

use super::{RESOLVED_WITHIN, Synchroniser, Unexchanged};
use crate::lookup::{self, Looked};
use crate::steering::Moment;

/// How often each of the project's resolvers is looked at: a day, as the
/// router's own keyring looks at its intermediate.
pub const LOOKED_AT_EVERY: Duration = Duration::from_hours(24);

/// How many days before the earlier end of a resolver's chain the look
/// begins to say it: thirty, the days the router's own keyring says its
/// intermediate's end from (`atomos_pki::authority::LAGGING_WITHIN`) -- a
/// month after a build would have issued another (decision 0392 point 3).
pub const WARNED_DAYS: i64 = 30;

/// A day, in the seconds certificates count in.
const DAY: i64 = 24 * 60 * 60;

/// What one look found: each resolver by its address and its name, and
/// what of it.
type Found = Vec<(SocketAddr, String, Looked)>;

/// A resolver's last good look: when its chain ends, and when the look saw
/// it, in seconds since 1970.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kept {
    /// When its chain ends: its own certificate and its router's issuing
    /// intermediate.
    pub ends: Ends,
    /// When the look saw it.
    pub seen: i64,
}

/// The looks as the synchroniser keeps them, in its memory alone (the
/// module's word on where they are kept).
#[derive(Debug)]
pub(super) struct Looks {
    /// When the next look is due; none while one is under way.
    next: Option<Instant>,
    /// Whether the clock was set when the last look began: one is due at
    /// once where it was not and is now.
    set_looked: bool,
    /// Each resolver's last good look, by its name.
    kept: BTreeMap<String, Kept>,
    /// When the why of each resolver whose certificate ended was last said,
    /// by its name, in seconds since 1970: once a day, by the look or by a
    /// key exchange.
    told: BTreeMap<String, i64>,
    /// Where a look's thread hands what it found.
    done: Sender<Found>,
    /// What the looks' threads found.
    finished: Receiver<Found>,
}

impl Looks {
    /// No look yet, the first due at `started`: no time is waited out in
    /// place of an event -- a front that answers no handshake yet, as a
    /// router's whose vault is still shut, is said as not answered, which
    /// claims no day ([`verdict`]).
    pub(super) fn new(started: Instant) -> Self {
        let (done, finished) = channel();
        Self {
            next: Some(started),
            set_looked: false,
            kept: BTreeMap::new(),
            told: BTreeMap::new(),
            done,
            finished,
        }
    }

    /// When the round's wait is to end for the looks at the latest: the
    /// next look where one is due, and `soon` while one is under way, whose
    /// result comes over a channel no `poll(2)` sees.
    pub(super) fn until(&self, soon: Instant) -> Instant {
        self.next.unwrap_or(soon)
    }
}

/// What a look is judged by: the machine's clock, `now`, and whether it is
/// `set` -- where it is not, no day is claimed that its `floor` alone does
/// not prove (the image's date, or the latest time the machine vouches
/// for), all in seconds since 1970.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Judged {
    /// The machine's clock.
    pub now: i64,
    /// The floor certificates are judged by.
    pub floor: i64,
    /// Whether the clock is set since the machine booted.
    pub set: bool,
}

impl Judged {
    /// The latest moment the time is sure to be at or after: the clock
    /// where it is set, else the floor.
    const fn surely(self) -> i64 {
        if self.set { self.now } else { self.floor }
    }
}

/// `left` seconds as a warning says how long is left: within a day "in a
/// day", else in whole days, rounded up -- as the router's own keyring
/// says it.
fn within(left: i64) -> String {
    match (left + DAY - 1) / DAY {
        days if days <= 1 => "in a day".to_owned(),
        days => format!("in {days} days"),
    }
}

/// Why no name is answered by the resolver `name`, whose certificate
/// ended at `ends`, in seconds since 1970 (REQ-TIME-288).
fn ended(name: &str, ends: i64) -> String {
    format!(
        "the project's resolver {name} presents a certificate that ended on {}: no name is \
         answered over TLS until its router is updated (decision 0392)",
        Moment::whole(ends)
    )
}

/// The critical line that a project's resolver presents a certificate that
/// ended, `text` whose and when: the look's verdict and the source that
/// presents it say it by this one place of its message (C-WARNINGS-2).
fn certificate_ended(text: String) -> atomos_journal::Said {
    (
        Priority::Critical,
        &PROJECT_RESOLVER_CERTIFICATE_ENDED,
        text,
    )
}

/// What is said of the resolver `name` at `address` that a look found
/// `looked`, its last good look `kept`, judged by `at` (REQ-TIME-287,
/// REQ-TIME-288) -- nothing where nothing is due:
///
/// - a chain taken whose earlier end lies [`WARNED_DAYS`] or fewer ahead,
///   by a clock that is set: at warning, both days and the update its
///   router needs; one further off, or judged by a clock not set, nothing;
/// - a chain refused because a certificate of it ended: at critical, the
///   day it ended and that no name is answered until the router is
///   updated;
/// - a front that closes before its handshake: where the last good look's
///   earlier end has passed, at critical as an end with the day of that
///   look, the one case a closed front is said as ended, as only a
///   certificate seen in its time gives a day; otherwise -- no look kept,
///   or a kept chain that still holds, as a router's whose vault is still
///   shut -- at notice, as not answered, which claims no day and warns of
///   nothing: its names are asked again when the network or the router
///   comes back;
/// - anything else -- a certificate not valid yet, one of another name or
///   root, no connection -- nothing: the failed lookups say it already,
///   and it claims no day.
#[must_use]
pub fn verdict(
    name: &str,
    address: SocketAddr,
    looked: &Looked,
    kept: Option<Kept>,
    at: Judged,
) -> Option<(Priority, &'static atomos_catalogue::Entry, String)> {
    let critical = |text| Some(certificate_ended(text));
    match looked {
        Looked::Presented(ends) if ends.earliest() <= at.surely() => {
            critical(ended(name, ends.earliest()))
        }
        Looked::Presented(ends) => {
            let left = ends.earliest() - at.now;
            (at.set && left <= WARNED_DAYS * DAY).then(|| {
                (
                    Priority::Warning,
                    &PROJECT_RESOLVER_CERTIFICATE_ENDING,
                    format!(
                        "the project's resolver {name} at {address} presents a certificate valid \
                         until {} issued by its router's intermediate valid until {}: names are \
                         answered over TLS until the earlier of the two, {}; its router needs an \
                         update before",
                        Moment::whole(ends.own),
                        Moment::whole(ends.issuer),
                        within(left)
                    ),
                )
            })
        }
        Looked::OutOfTime(certificate) if certificate.ended => {
            critical(ended(name, certificate.ends))
        }
        Looked::Closed => match kept {
            Some(kept) if kept.ends.earliest() <= at.surely() => critical(format!(
                "the project's resolver {name} at {address} closes before its handshake, and the \
                 certificate its last good look saw on {} ended on {}: no name is answered over \
                 TLS until its router is updated (decision 0392)",
                Moment::whole(kept.seen),
                Moment::whole(kept.ends.earliest())
            )),
            Some(_) | None => Some((
                Priority::Notice,
                &PROJECT_RESOLVER_UNANSWERED,
                format!(
                    "the project's resolver {name} at {address} closes before its handshake: no \
                     name is answered by it now, and they are asked of it again when the network \
                     or its router comes back"
                ),
            )),
        },
        Looked::OutOfTime(_) | Looked::Failed(_) => None,
    }
}

/// The machine's clock, in seconds since 1970: nought for a clock before
/// it.
fn wall_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

impl Synchroniser {
    /// The daily look, where the configuration names the project's
    /// resolvers over TLS ([`Synchroniser::names_over_tls`]): begun on a
    /// thread of its own where due -- as the process starts, at once when
    /// the clock is set since the last one began, and a day after each -- judged by the dates a
    /// key exchange is judged by; and what one found, taken in and said
    /// ([`Synchroniser::looked`]).
    pub(super) fn look(&mut self, journal: &mut dyn Journal) {
        let Some(over) = self.over_tls.clone() else {
            return;
        };
        let now = Instant::now();
        if self.set && !self.looks.set_looked && self.looks.next.is_some() {
            self.looks.next = Some(now);
        }
        if self.looks.next.is_some_and(|next| next <= now) {
            self.looks.next = None;
            self.looks.set_looked = self.set;
            let dates = self.dates();
            let done = self.looks.done.clone();
            std::thread::spawn(move || {
                let _ = done.send(lookup::look(&over, dates, RESOLVED_WITHIN));
            });
        }
        while let Ok(found) = self.looks.finished.try_recv() {
            self.looks.next = Some(Instant::now() + LOOKED_AT_EVERY);
            self.looked(&found, wall_seconds(), journal);
        }
    }

    /// What a look `found` said, taken in at `now`, the machine's clock in
    /// seconds since 1970: each resolver whose chain was taken kept as its
    /// last good look, and each one's [`verdict`] said.
    pub(super) fn looked(
        &mut self,
        found: &[(SocketAddr, String, Looked)],
        now: i64,
        journal: &mut dyn Journal,
    ) {
        let at = Judged {
            now,
            floor: self.floor,
            set: self.set,
        };
        for (address, name, looked) in found {
            if let Looked::Presented(ends) = looked {
                let kept = Kept {
                    ends: *ends,
                    seen: now,
                };
                self.looks.kept.insert(name.clone(), kept);
            }
            let kept = self.looks.kept.get(name).copied();
            let Some((priority, message, text)) = verdict(name, *address, looked, kept, at) else {
                continue;
            };
            if priority == Priority::Critical {
                self.looks.told.insert(name.clone(), now);
            }
            journal.say(priority, message, text);
        }
    }

    /// Why a key exchange `error` failed, after the reason its line says,
    /// where its server's name could not be asked because a project's
    /// resolver presents a certificate that ended (REQ-TIME-288) -- said
    /// besides at critical, once a day for each resolver, the daily look's
    /// line counted; nothing for any other failure.
    pub(super) fn unnamed(&mut self, error: &Unexchanged, journal: &mut dyn Journal) -> String {
        self.unnamed_at(error, wall_seconds(), journal)
    }

    /// [`Synchroniser::unnamed`], the machine's clock reading `now`, in
    /// seconds since 1970.
    fn unnamed_at(&mut self, error: &Unexchanged, now: i64, journal: &mut dyn Journal) -> String {
        let Unexchanged::Unresolved { source, .. } = error else {
            return String::new();
        };
        let Some((name, _, certificate)) = source.ended() else {
            return String::new();
        };
        let why = ended(name, certificate.ends);
        if self
            .looks
            .told
            .get(name)
            .is_none_or(|told| now - told >= DAY)
        {
            self.looks.told.insert(name.to_owned(), now);
            let (priority, message, text) = certificate_ended(why.clone());
            journal.say(priority, message, text);
        }
        format!("; {why}")
    }
}

#[cfg(test)]
mod tests {
    //! The look's verdicts at a faked clock around the end of a router's
    //! chain (technique: boundary values -- thirty-one days before, thirty,
    //! the last day, the day after -- and equivalence partitioning over
    //! what a look finds and what was kept), and the synchroniser keeping
    //! its last good look and saying an ended certificate once a day.

    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use atomos_cryptography::tls::{self, Ends, Untimely};
    use atomos_journal::message::time::{
        NTS_KEYS_NOT_AGREED, PROJECT_RESOLVER_CERTIFICATE_ENDED,
        PROJECT_RESOLVER_CERTIFICATE_ENDING, PROJECT_RESOLVER_UNANSWERED,
    };
    use atomos_journal::{Priority, Recording};

    use super::{DAY, Judged, Kept, verdict};
    use crate::lookup::{self, Looked};
    use crate::synchronise::Unexchanged;
    use crate::synchronise::tests::synchroniser;

    /// 2027-03-31, noon: the day the router's intermediate ends in these
    /// tests, ninety days after an image of 2026-12-31.
    const ENDS: i64 = 1_806_494_400;

    /// The router's front, on DNS over TLS's port.
    fn address() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 853)
    }

    /// A chain whose own certificate ends a week after its router's
    /// intermediate, which ends at [`ENDS`]: the router's keyring issues the
    /// front's certificate for thirty days from its intermediate, never
    /// past it -- here the earlier end is the intermediate's.
    const fn chain() -> Ends {
        Ends {
            own: ENDS + 7 * DAY,
            issuer: ENDS,
        }
    }

    /// The clock set, reading `now`.
    const fn set_at(now: i64) -> Judged {
        Judged {
            now,
            floor: ENDS - 90 * DAY,
            set: true,
        }
    }

    /// What is said of a front found `looked`, `kept` its last good look,
    /// at `at`: its priority, its message's name and its text.
    fn said(
        looked: &Looked,
        kept: Option<Kept>,
        at: Judged,
    ) -> Option<(Priority, &'static str, String)> {
        verdict("gw.home.arpa", address(), looked, kept, at)
            .map(|(priority, message, text)| (priority, message.id, text))
    }

    /// Verifies: REQ-TIME-287. Technique: boundary. Oracle: specification.
    ///
    /// Thirty-one days before the earlier end nothing is said; thirty days
    /// before, a warning naming both days; on the last day a warning "in a
    /// day". The breaker: a warning from thirty-one days on, or none on the
    /// last day, as a bound counted in whole days rounded down would give.
    #[test]
    fn a_chain_is_said_from_thirty_days_before_its_end_and_on_its_last_day() {
        let presented = Looked::Presented(chain());
        assert_eq!(said(&presented, None, set_at(ENDS - 31 * DAY)), None);
        assert_eq!(said(&presented, None, set_at(ENDS - 30 * DAY - 1)), None);
        let (priority, message, text) =
            said(&presented, None, set_at(ENDS - 30 * DAY)).expect("said thirty days before");
        assert_eq!(
            (priority, message),
            (Priority::Warning, PROJECT_RESOLVER_CERTIFICATE_ENDING.id)
        );
        assert_eq!(
            text,
            "the project's resolver gw.home.arpa at 192.168.1.1:853 presents a certificate valid \
             until 2027-04-07T12:00:00Z issued by its router's intermediate valid until \
             2027-03-31T12:00:00Z: names are answered over TLS until the earlier of the two, in \
             30 days; its router needs an update before"
        );
        for last in [ENDS - DAY, ENDS - 1] {
            let (priority, _, text) = said(&presented, None, set_at(last)).expect("said");
            assert_eq!(priority, Priority::Warning);
            assert!(text.contains(", in a day; its router"), "{text}");
        }
    }

    /// Verifies: REQ-TIME-287. Technique: partition. Oracle: specification.
    ///
    /// A chain judged by a clock that is not set warns of nothing, however
    /// near its end: the floor proves no day ahead of it. The breaker: a
    /// warning by an unset clock, which a clock far ahead would raise for
    /// every resolver.
    #[test]
    fn a_clock_not_set_warns_of_no_end_ahead() {
        let unset = Judged {
            set: false,
            ..set_at(ENDS - DAY)
        };
        assert_eq!(said(&Looked::Presented(chain()), None, unset), None);
    }

    /// Verifies: REQ-TIME-288. Technique: boundary. Oracle: specification.
    ///
    /// The day after the end, the front's chain refused for its
    /// intermediate's end is said at critical with the day it ended and why
    /// no name is answered; a certificate not valid yet claims no end. The
    /// breaker: an ended certificate said as any refusal, or one not valid
    /// yet said as ended.
    #[test]
    fn the_day_after_the_end_is_said_at_critical_and_a_start_ahead_claims_nothing() {
        let refused = |ended: bool| {
            Looked::OutOfTime(Untimely {
                depth: 1,
                ended,
                begins: ENDS - 90 * DAY,
                ends: ENDS,
                judged: ENDS + DAY,
            })
        };
        assert_eq!(
            said(&refused(true), None, set_at(ENDS + DAY)),
            Some((
                Priority::Critical,
                PROJECT_RESOLVER_CERTIFICATE_ENDED.id,
                "the project's resolver gw.home.arpa presents a certificate that ended on \
                 2027-03-31T12:00:00Z: no name is answered over TLS until its router is updated \
                 (decision 0392)"
                    .to_owned()
            ))
        );
        assert_eq!(said(&refused(false), None, set_at(ENDS + DAY)), None);
    }

    /// Verifies: REQ-TIME-288. Technique: partition. Oracle: specification.
    ///
    /// A front that closes before its handshake: with a last good look
    /// whose end has passed, said at critical with the day of that look and
    /// the end it saw; with one whose end lies ahead, or with none, at
    /// notice as not answered, which claims no end and warns of nothing.
    /// The breaker: a kept day forgotten, or an end claimed of a front
    /// whose kept chain still holds or that was never seen.
    #[test]
    fn a_front_that_closes_is_said_ended_by_its_last_good_look_alone() {
        let kept = Kept {
            ends: chain(),
            seen: ENDS - 2 * DAY,
        };
        assert_eq!(
            said(&Looked::Closed, Some(kept), set_at(ENDS + DAY)),
            Some((
                Priority::Critical,
                PROJECT_RESOLVER_CERTIFICATE_ENDED.id,
                "the project's resolver gw.home.arpa at 192.168.1.1:853 closes before its \
                 handshake, and the certificate its last good look saw on 2027-03-29T12:00:00Z \
                 ended on 2027-03-31T12:00:00Z: no name is answered over TLS until its router is \
                 updated (decision 0392)"
                    .to_owned()
            ))
        );
        for kept in [Some(kept), None] {
            let at = if kept.is_some() {
                ENDS - DAY
            } else {
                ENDS + DAY
            };
            let (priority, message, text) = said(&Looked::Closed, kept, set_at(at)).expect("said");
            assert_eq!(
                (priority, message),
                (Priority::Notice, PROJECT_RESOLVER_UNANSWERED.id)
            );
            assert!(
                text.contains("closes before its handshake: no name is answered by it now"),
                "{text}"
            );
            assert!(!text.contains("ended"), "{text}");
        }
    }

    /// Verifies: REQ-TIME-288. Technique: partition. Oracle: specification.
    ///
    /// A front that answers under another name, or of another root, or
    /// takes no connection, is said by nothing of the look's: no end is
    /// claimed, and the failed lookups say it as before. The breaker: every
    /// refusal said as an ended certificate.
    #[test]
    fn a_front_refused_for_another_reason_claims_no_end() {
        let other = Looked::Failed(
            "TLS with gw.home.arpa: certificate verify failed: hostname mismatch".to_owned(),
        );
        for at in [set_at(ENDS - DAY), set_at(ENDS + DAY)] {
            assert_eq!(said(&other, None, at), None);
        }
    }

    /// Verifies: REQ-TIME-287, REQ-TIME-288. Technique: state-transition.
    /// Oracle: specification.
    ///
    /// The synchroniser keeps the days of a resolver's last good look and
    /// says by them that a front which closes before its handshake the day
    /// after had ended. The breaker: no day kept between two looks.
    #[test]
    fn the_last_good_look_is_kept_between_looks() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut synchroniser = synchroniser(&[], false, directory.path());
        synchroniser.set = true;
        let mut journal = Recording::default();
        let name = "gw.home.arpa".to_owned();
        synchroniser.looked(
            &[(address(), name.clone(), Looked::Presented(chain()))],
            ENDS - 31 * DAY,
            &mut journal,
        );
        assert_eq!(journal.entries.len(), 0, "{journal:?}");
        synchroniser.looked(
            &[(address(), name, Looked::Closed)],
            ENDS + DAY,
            &mut journal,
        );
        let ended = journal.of(&PROJECT_RESOLVER_CERTIFICATE_ENDED);
        let [entry] = ended.as_slice() else {
            panic!("one entry of an ended certificate: {journal:?}");
        };
        assert_eq!(entry.priority, Priority::Critical);
        assert!(
            entry
                .text
                .contains("its last good look saw on 2027-02-28T12:00:00Z"),
            "{}",
            entry.text
        );
    }

    /// Verifies: REQ-TIME-288. Technique: partition, boundary. Oracle:
    /// specification.
    ///
    /// A key exchange whose server's name could not be asked because the
    /// project's resolver presents a certificate that ended says why in
    /// its own line, and the critical why once a day: again only a day
    /// later. Every other failure adds nothing. The breaker: the why said
    /// only as keys not agreed, or at critical at every retry.
    #[test]
    fn a_key_exchange_refused_an_ended_resolver_says_why_once_a_day() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut synchroniser = synchroniser(&[], false, directory.path());
        let refused = |ended: bool| Unexchanged::Unresolved {
            name: "nts.example".to_owned(),
            source: lookup::Error::Unproven {
                name: "gw.home.arpa".to_owned(),
                address: address(),
                source: Box::new(tls::Error::OutOfTime {
                    host: "gw.home.arpa".to_owned(),
                    why: "certificate verify failed: certificate has expired".to_owned(),
                    certificate: Untimely {
                        depth: 1,
                        ended,
                        begins: ENDS - 90 * DAY,
                        ends: ENDS,
                        judged: ENDS + DAY,
                    },
                }),
            },
        };
        let mut journal = Recording::default();
        let why = synchroniser.unnamed_at(&refused(true), ENDS + DAY, &mut journal);
        assert_eq!(
            why,
            "; the project's resolver gw.home.arpa presents a certificate that ended on \
             2027-03-31T12:00:00Z: no name is answered over TLS until its router is updated \
             (decision 0392)"
        );
        for again in [ENDS + DAY + 1, ENDS + 2 * DAY - 1] {
            assert_eq!(
                synchroniser.unnamed_at(&refused(true), again, &mut journal),
                why
            );
        }
        assert_eq!(journal.of(&PROJECT_RESOLVER_CERTIFICATE_ENDED).len(), 1);
        synchroniser.unnamed_at(&refused(true), ENDS + 2 * DAY, &mut journal);
        let ended = journal.of(&PROJECT_RESOLVER_CERTIFICATE_ENDED);
        assert_eq!(ended.len(), 2);
        assert!(
            ended
                .iter()
                .all(|entry| entry.priority == Priority::Critical)
        );
        // A certificate not valid yet, and a resolver that took no
        // connection, add nothing.
        assert_eq!(
            synchroniser.unnamed_at(&refused(false), ENDS + 3 * DAY, &mut journal),
            ""
        );
        let unreached = Unexchanged::Unresolved {
            name: "nts.example".to_owned(),
            source: lookup::Error::Unreached {
                name: "gw.home.arpa".to_owned(),
                address: address(),
                source: std::io::ErrorKind::ConnectionRefused.into(),
            },
        };
        assert_eq!(
            synchroniser.unnamed_at(&unreached, ENDS + 3 * DAY, &mut journal),
            ""
        );
        assert_eq!(journal.of(&PROJECT_RESOLVER_CERTIFICATE_ENDED).len(), 2);
        assert_eq!(journal.of(&NTS_KEYS_NOT_AGREED).len(), 0);
    }
}
