// SPDX-License-Identifier: Apache-2.0

//! The classes a session's ending falls into (research pppoe-experience
//! section 4.4): one closed type, the fact the renewal, the model and the
//! metrics (roadmap M21.32) read, with what each class is said as and how
//! the client dials again after it.
//!
//! The client decides the wait ([`atomos_network_pppoe`]'s back-off, held
//! by its own tests); [`Class::redial`] says that policy in the class's
//! words for the model and the journal, and [`Ended::redial`] carries the
//! wait the client chose for this ending.

use std::time::Duration;

use atomos_network_pppoe::Failure;

/// How close to the learnt deadline a provider's ending is its deadline,
/// and how close the ages of the endings that teach one are (research section
/// 4.2: "within +-15 min of the same age").
pub const TOLERANCE: Duration = Duration::from_mins(15);

/// How many sessions shorter than [`atomos_network_pppoe::STABLE`] make a
/// line flap (research section 4.4).
pub const FLAPS: usize = 3;

/// Within how long [`FLAPS`] short sessions make a line flap.
pub const FLAPPING: Duration = Duration::from_mins(10);

/// How long an outage lasts before it is an alarm rather than a finding
/// (research section 4.4, its threshold a guess to be measured on real
/// lines, M21.26).
pub const OUTAGE_ALARM: Duration = Duration::from_mins(5);

/// Why a session ended, as the renewal and the monitoring tell causes
/// apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// Our own renewal.
    Planned,
    /// The concentrator ended a session at the line's deadline: its
    /// Terminate-Request or PADT at the age learnt, within [`TOLERANCE`].
    ProviderDeadline,
    /// The concentrator ended a session at another age.
    ProviderEnding,
    /// The line was lost: echoes unanswered, a control protocol that never
    /// answered or converged, a looped-back link, no address a host can
    /// have, or MD5 the machine could not compute.
    Outage,
    /// The concentrator refused the account, its method or the session.
    Credentials,
    /// The concentrator refused IPv4 and offered IPv6CP: a DS-Lite line,
    /// which atomos, IPv4 inside and outside (Q-570, F06), does not carry.
    DsLite,
    /// [`FLAPS`] sessions shorter than [`atomos_network_pppoe::STABLE`]
    /// within [`FLAPPING`].
    Flapping,
}

/// How the client dials again after a class of ending.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Redial {
    /// At once.
    AtOnce,
    /// At once the first time since the last stable session, then as an
    /// outage.
    AtOnceOnce,
    /// After waits doubling from the first to the last, spread a fifth.
    Doubling {
        /// The first wait.
        first: Duration,
        /// The longest.
        last: Duration,
    },
    /// After this long, spread a fifth.
    After(Duration),
    /// After the waits of the ending's own cause, which a short session
    /// does not reset.
    Kept,
}

/// What an ending is to the monitoring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    /// Counted, and nothing else: expected.
    Counted,
    /// A finding, which becomes an alarm where the line stays down this
    /// long.
    Finding(Option<Duration>),
    /// An alarm: a person has to act.
    Alarm,
}

impl Class {
    /// Every class, in order.
    pub const ALL: [Self; 7] = [
        Self::Planned,
        Self::ProviderDeadline,
        Self::ProviderEnding,
        Self::Outage,
        Self::Credentials,
        Self::DsLite,
        Self::Flapping,
    ];

    /// Its name, as the model and the metrics say it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::ProviderDeadline => "provider_deadline",
            Self::ProviderEnding => "provider_ending",
            Self::Outage => "outage",
            Self::Credentials => "credentials",
            Self::DsLite => "ds_lite",
            Self::Flapping => "flapping",
        }
    }

    /// How the client dials again after it (research section 4.4).
    #[must_use]
    pub fn redial(self) -> Redial {
        match self {
            Self::Planned | Self::ProviderDeadline => Redial::AtOnce,
            Self::ProviderEnding => Redial::AtOnceOnce,
            Self::Outage => Redial::Doubling {
                first: Duration::from_secs(1),
                last: Duration::from_mins(1),
            },
            Self::Credentials => Redial::Doubling {
                first: Duration::from_secs(30),
                last: Duration::from_mins(5),
            },
            Self::DsLite => Redial::After(Duration::from_mins(30)),
            Self::Flapping => Redial::Kept,
        }
    }

    /// What it is to the monitoring (research section 4.4): neither a
    /// planned renewal nor the provider's deadline is an alarm.
    #[must_use]
    pub fn signal(self) -> Signal {
        match self {
            Self::Planned | Self::ProviderDeadline => Signal::Counted,
            Self::ProviderEnding => Signal::Finding(None),
            Self::Outage => Signal::Finding(Some(OUTAGE_ALARM)),
            Self::Credentials | Self::DsLite | Self::Flapping => Signal::Alarm,
        }
    }

    /// Its place in [`Class::ALL`].
    #[must_use]
    pub fn index(self) -> usize {
        self as usize
    }
}

/// What an ending's cause is, before the line's history is asked: the
/// concentrator's own ending, which the deadline decides between
/// [`Class::ProviderDeadline`] and [`Class::ProviderEnding`], or a class
/// the cause alone gives. `None` for a stop, which ends no line.
#[must_use]
pub fn cause(failure: &Failure) -> Option<Cause> {
    let class = match failure {
        Failure::Stopped => return None,
        Failure::Terminated { .. } | Failure::EndedByConcentrator => return Some(Cause::Provider),
        Failure::Renewed => Class::Planned,
        Failure::NoMd5
        | Failure::Unanswered { .. }
        | Failure::Unconverged { .. }
        | Failure::Rejected { .. }
        | Failure::NoNetwork
        | Failure::LineDead
        | Failure::LoopedBack
        // A PADS error -- the concentrator out of resources, or a service it
        // does not offer now -- refuses the session before any account is
        // asked: no credential is wrong (research section 4.4 classes the
        // account's refusal alone so).
        | Failure::SessionRefused { .. } => Class::Outage,
        Failure::MethodRefused { .. }
        | Failure::AuthenticationRefused { .. }
        | Failure::AuthenticationUnanswered { .. } => Class::Credentials,
        Failure::Ipv6Only => Class::DsLite,
    };
    Some(Cause::Of(class))
}

/// An ending's cause, as [`cause`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// The concentrator ended the session: its Terminate-Request or PADT.
    Provider,
    /// Any other cause, by its class.
    Of(Class),
}

/// An ending, classified: the typed fact the model, the journal and the
/// metrics read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ended {
    /// Its class.
    pub class: Class,
    /// How long the session had been confirmed, where one was.
    pub age: Option<Duration>,
    /// When the client dials again, as it chose: never, once stopped.
    pub redial: Option<Duration>,
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_network_pppoe::{Failure, Protocol};
    use atomos_pppoe::ppp::Method;

    use super::{Cause, Class, Redial, Signal, cause};

    /// Verifies: REQ-NET-804. Technique: partition. Oracle: specification --
    /// research section 4.4's table.
    #[test]
    fn every_failure_has_the_class_of_its_cause_and_a_stop_none() {
        let causes = [
            (Failure::Stopped, None),
            (
                Failure::Terminated {
                    message: "Connect time expired".to_owned(),
                },
                Some(Cause::Provider),
            ),
            (Failure::EndedByConcentrator, Some(Cause::Provider)),
            (Failure::Renewed, Some(Cause::Of(Class::Planned))),
            (Failure::NoMd5, Some(Cause::Of(Class::Outage))),
            (
                Failure::Unanswered {
                    protocol: Protocol::Lcp,
                },
                Some(Cause::Of(Class::Outage)),
            ),
            (
                Failure::Unconverged {
                    protocol: Protocol::Ipcp,
                },
                Some(Cause::Of(Class::Outage)),
            ),
            (
                Failure::Rejected {
                    protocol: Protocol::Lcp,
                },
                Some(Cause::Of(Class::Outage)),
            ),
            (Failure::NoNetwork, Some(Cause::Of(Class::Outage))),
            (Failure::LineDead, Some(Cause::Of(Class::Outage))),
            (Failure::LoopedBack, Some(Cause::Of(Class::Outage))),
            (
                Failure::SessionRefused {
                    error: "AC-System-Error",
                    text: String::new(),
                },
                Some(Cause::Of(Class::Outage)),
            ),
            (
                Failure::MethodRefused {
                    method: Method::Pap,
                },
                Some(Cause::Of(Class::Credentials)),
            ),
            (
                Failure::AuthenticationRefused {
                    method: Method::ChapMd5,
                    message: "Authentication failure".to_owned(),
                },
                Some(Cause::Of(Class::Credentials)),
            ),
            (
                Failure::AuthenticationUnanswered {
                    method: Method::ChapMd5,
                },
                Some(Cause::Of(Class::Credentials)),
            ),
            (Failure::Ipv6Only, Some(Cause::Of(Class::DsLite))),
        ];
        for (failure, wanted) in causes {
            assert_eq!(cause(&failure), wanted, "{failure:?}");
        }
    }

    /// Verifies: REQ-NET-804. Technique: partition. Oracle: specification --
    /// research section 4.4: no alarm for a planned renewal or the provider's
    /// deadline; the redial column.
    #[test]
    fn each_class_says_its_redial_and_its_signal() {
        let table = [
            (Class::Planned, Redial::AtOnce, Signal::Counted),
            (Class::ProviderDeadline, Redial::AtOnce, Signal::Counted),
            (
                Class::ProviderEnding,
                Redial::AtOnceOnce,
                Signal::Finding(None),
            ),
            (
                Class::Outage,
                Redial::Doubling {
                    first: Duration::from_secs(1),
                    last: Duration::from_mins(1),
                },
                Signal::Finding(Some(Duration::from_mins(5))),
            ),
            (
                Class::Credentials,
                Redial::Doubling {
                    first: Duration::from_secs(30),
                    last: Duration::from_mins(5),
                },
                Signal::Alarm,
            ),
            (
                Class::DsLite,
                Redial::After(Duration::from_mins(30)),
                Signal::Alarm,
            ),
            (Class::Flapping, Redial::Kept, Signal::Alarm),
        ];
        assert_eq!(table.len(), Class::ALL.len());
        for ((class, redial, signal), listed) in table.into_iter().zip(Class::ALL) {
            assert_eq!(class, listed);
            assert_eq!(class.redial(), redial, "{class:?}");
            assert_eq!(class.signal(), signal, "{class:?}");
            assert_eq!(Class::ALL[class.index()], class);
        }
        let names: Vec<_> = Class::ALL.iter().map(|class| class.word()).collect();
        assert_eq!(
            names,
            [
                "planned",
                "provider_deadline",
                "provider_ending",
                "outage",
                "credentials",
                "ds_lite",
                "flapping"
            ]
        );
    }
}
