// SPDX-License-Identifier: Apache-2.0

//! The time service's interface (decision 0207): `de.ts13.atomos.Time`,
//! on atomos's own Varlink (decision 0136), at [`SOCKET`] -- what the
//! synchronising process knows of the machine's clock, asked (`Status`)
//! and followed (`Watch`), as the owner decided programs learn the clock's
//! state: through an interface of the time service, never a file
//! (D-20261224-1329-4). Its description is
//! `data/de.ts13.atomos.Time.varlink`.
//!
//! - [`Synchronisation`] and its parts: how the clock stands
//!   ([`Standing`]), how exact it is thought, what a server of it says
//!   (RFC 5905 section 7.3), each source's part ([`Source`]), and this
//!   boot's last trusted moment ([`BootMoment`]) and whether its clock
//!   jumped since, which `atomos-time trusted` judges by; and the
//!   form `atomos-time status` prints it in ([`Synchronisation::written`]).
//! - [`wire`]: a synchronisation as the interface carries it, written and
//!   read -- the one reader of it, held to the interface's types and
//!   bounds.
//! - [`client`]: the one client, every caller's -- `atomos-time wait`,
//!   `atomos-time status`, `atomos-time serve` and whatever else waits for
//!   the clock: a status asked, a synchronisation followed, and the waits
//!   for a synchronised clock ([`client::wait`], [`client::synchronised`]).
//!   A program on GLib's main loop, which may not wait on its main thread,
//!   asks through its loop's own Varlink follower and reads each answer
//!   with [`wire`], as the Settings' Date & Time page does (decision 0207,
//!   amended 2026-12-25).
//! - [`server`]: the one server, which the synchronising process serves
//!   the interface by, and atomos-testd its world's clock to the world's
//!   time servers (decision 0132); [`serving`], that server on a thread of
//!   its own, for an owner with no loop of its own to wait in.
//!
//! **Socket activation.** systemd listens at [`SOCKET`] from the start of
//! the boot (`atomos-time.socket`) and starts the synchronising process at
//! the first connection, which it hands the socket: a program that starts
//! before the time service connects all the same, and its call is answered
//! once the service has started -- it waits on the socket, never on a
//! timer of its own.
//!
//! **Who may ask.** Anyone: nothing the interface says is secret -- the
//! servers are the image's, the state is what `timedatectl` tells anyone
//! -- and no method changes anything. The server takes its connections
//! through atomos-serving's one core ([`atomos_serving::Serving`], decision
//! 0381), which counts each by the user the kernel names
//! ([`server::caps`]): the people of the machine together hold half the
//! connections at most, and one account no more than its share, so that
//! no stranger crowds out the system's own callers -- the waiter, the
//! updater, the server of the clock -- for whom the other half is kept.
//! (The observation socket of ntpd-rs, everyone's and unbounded, was its
//! audit finding NTP-041.)
//!
//! **A service that does not answer is no clock.** Every wait of the
//! client has its deadline: a connection made, a call sent and a first
//! answer had within [`client::ANSWERED_WITHIN`] or the bound its caller
//! names. A service that cannot be reached, or does not answer in time,
//! is an error of its own ([`client::Error`]) -- never a clock set, and
//! never waited for without an end.
//!
//! ```
//! use atomos_time_interface::{Source, Standing, State, Synchronisation};
//!
//! let synchronisation = Synchronisation {
//!     standing: Standing::Synchronised,
//!     offset: Some(-123_456),
//!     uncertainty: Some(456_789),
//!     quorum: 2,
//!     stratum: 2,
//!     sources: vec![Source {
//!         name: "ptbtime1.ptb.de".to_owned(),
//!         operator: Some("ptb.de".to_owned()),
//!         state: State::Agreeing,
//!         offset: Some(12_000),
//!         uncertainty: Some(300_000),
//!         reason: None,
//!     }],
//!     ..Synchronisation::default()
//! };
//! // The reply the interface carries it in, read back as itself.
//! let reply = synchronisation.reply(false);
//! assert_eq!(Synchronisation::replied(&reply.parameters)?, synchronisation);
//! // As `atomos-time status` prints it, one fact a line.
//! let written = synchronisation.written();
//! assert!(written.lines().any(|line| line == "clock synchronised"));
//! assert!(written.lines().any(|line| line == "source ptbtime1.ptb.de ptb.de agreeing 12000 300000"));
//! # Ok::<(), atomos_time_interface::wire::Malformed>(())
//! ```
//!
//! ## Why it is a crate of its own
//!
//! The interface has two servers -- the time service's synchronising
//! process, and atomos-testd's keeper of the world's clock, whose
//! synchronisation the world's time servers, `atomos-time serve` itself,
//! answer from (decision 0132) -- and its clients are other programs, and
//! a program's library is no other program's dependency (CONTRIBUTING.md
//! §5d rule 4). So its one definition is a crate of its own, on Varlink's,
//! the serving core's, the peer's, atomos's namespace's and the kernel's
//! interface crates (atomos-syscall, atomos-syscall-process) and
//! atomos-error alone: who serves or asks the interface inherits nothing
//! of the time service through it. It is also where the build writes the
//! service's configuration, [`CONFIGURATION`] (decision 0367) -- one
//! constant, so that no crate links the program's library for a name
//! (CONTRIBUTING §5d rule 4).

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::time::Duration;

use atomos_varlink::service::Interface;

pub mod client;
pub mod server;
pub mod serving;
pub mod wire;

/// The interface: its name, atomos's own (decision 0319), and its
/// description, which declares it -- included by its file's path written
/// out, as the modules' cache epochs follow a literal path alone (§13), the
/// crate being linked by the time module; the test below holds the file
/// to the name.
pub const DEFINITION: Interface = Interface::new(
    atomos_namespace::name!("Time"),
    include_str!("../data/de.ts13.atomos.Time.varlink"),
);

/// Where the build writes the time service's configuration (decision
/// 0367): what `atomos-time`, `atomos-config`'s claims and its project's
/// coherence share.
pub const CONFIGURATION: &str = "/etc/atomos/time.yaml";

/// The interface's name.
pub const INTERFACE: &str = DEFINITION.name().word();

/// Its description.
pub const DESCRIPTION: &str = DEFINITION.description();

/// Where the time service listens: its socket unit's `ListenStream=`, in
/// its runtime directory, named by its interface as systemd's own services
/// name theirs (`/run/systemd/io.systemd.Hostname`).
pub const SOCKET: &str = atomos_namespace::varlink_socket!("atomos-time", "Time");

/// The method that asks the synchronisation now.
pub const STATUS: &str = atomos_namespace::reverse_domain!("Time", "Status");

/// The method that follows it.
pub const WATCH: &str = atomos_namespace::reverse_domain!("Time", "Watch");

/// How old a synchronisation may be and still say the clock: twice the
/// longest `atomos-time synchronise` waits between two rounds (its
/// `LAST_RETRY`, 1024 s), so that a live synchroniser is never taken for a
/// dead one, while one that hangs is found within 35 minutes. The one
/// bound of every reader of a synchronisation -- `atomos-time serve`,
/// which serves and trusts none older, and the status agent, which says
/// the clock unknown past it (decision 0302) -- so that two readers of
/// one synchronisation never disagree.
pub const STALE_AFTER: Duration = Duration::from_secs(2048);

/// What the time service knows of the clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Synchronisation {
    /// How the clock stands.
    pub standing: Standing,
    /// How far the clock is thought off, in nanoseconds: positive where it
    /// is behind.
    pub offset: Option<i64>,
    /// How surely, one standard deviation, in nanoseconds.
    pub uncertainty: Option<i64>,
    /// How many known operators must agree (decision 0207).
    pub quorum: usize,
    /// The stratum a server of this clock answers with (RFC 5905 section
    /// 7.3): one more than the source followed's, sixteen while the clock
    /// is not synchronised.
    pub stratum: u8,
    /// RFC 5905's reference identifier of the source followed.
    pub reference: u32,
    /// The round trip to the primary reference, in nanoseconds, where
    /// synchronised.
    pub root_delay: Option<i64>,
    /// The most the clock is off from it by at `updated` besides half the
    /// root delay, in nanoseconds, where synchronised: RFC 5905's root
    /// dispersion, a bound -- five standard deviations and the offset
    /// still to be slewed, as `atomos-time` says it.
    pub root_dispersion: Option<i64>,
    /// When the synchronisation was taken, in nanoseconds since 1970,
    /// where synchronised: the moment `root_dispersion` held at.
    pub updated: Option<i64>,
    /// The leap second the sources agree is ahead.
    pub leap: LeapSecond,
    /// This boot's last trusted moment: the clocks as they were read when
    /// the synchronisation of a clock that kept time was last taken,
    /// before its clock jumped -- none before the first.
    pub trusted: Option<BootMoment>,
    /// Whether the wall clock jumped ahead in this boot, after it was
    /// trusted: ran ahead of the time since the boot by more than the time
    /// service's own steering moves it. Never taken back within the boot.
    pub jumped: bool,
    /// Each source, in the order the configuration names them, the
    /// hypervisor's clock last.
    pub sources: Vec<Source>,
}

impl Default for Synchronisation {
    /// A clock nothing is known of: unset, of stratum sixteen.
    fn default() -> Self {
        Self {
            standing: Standing::Unset,
            offset: None,
            uncertainty: None,
            quorum: 0,
            stratum: 16,
            reference: 0,
            root_delay: None,
            root_dispersion: None,
            updated: None,
            leap: LeapSecond::None,
            trusted: None,
            jumped: false,
            sources: Vec::new(),
        }
    }
}

/// The wall clock and the boot's clock, read one right after the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootMoment {
    /// `CLOCK_REALTIME`, in nanoseconds since 1970.
    pub realtime: i64,
    /// `CLOCK_BOOTTIME`, in nanoseconds since the boot, the time suspended
    /// counted: what the wall clock moves by while nothing sets it, but
    /// for its steering.
    pub boottime: i64,
}

/// How the clock stands (decision 0207).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// Not set by the time service since the machine booted.
    Unset,
    /// Set from sources that met the quorum and kept since, which the
    /// kernel says too, its maximum error a second at most: what every
    /// waiter waits for.
    Synchronised,
    /// Set since the machine booted, and no longer synchronised: the
    /// quorum or the kernel's word lost, the clock running on as it was
    /// kept -- a clock's holdover (ITU-T G.810).
    Holdover,
    /// Nothing this machine reaches can set its clock -- no server to ask,
    /// and no hypervisor's clock read once udev had its patience to name
    /// it -- and why: a bounded waiter ends at once, as after its time;
    /// one with no bound waits on, as a clock read later withdraws it.
    Unsettable {
        /// Why, as the service says it.
        reason: String,
    },
}

impl Standing {
    /// The word the interface writes it with.
    #[must_use]
    pub const fn word(&self) -> &'static str {
        match self {
            Self::Unset => "unset",
            Self::Synchronised => "synchronised",
            Self::Holdover => "holdover",
            Self::Unsettable { .. } => "unsettable",
        }
    }
}

/// The leap second announced for the end of the day (RFC 5905 section
/// 7.3's leap indicator, of a clock that keeps time).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeapSecond {
    /// None.
    None,
    /// A second inserted: the last minute has 61.
    Insert,
    /// A second deleted: the last minute has 59.
    Delete,
}

impl LeapSecond {
    /// Every announcement, in the order the interface names them.
    pub const EVERY: [Self; 3] = [Self::None, Self::Insert, Self::Delete];

    /// The word the interface writes it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Insert => "insert",
            Self::Delete => "delete",
        }
    }
}

/// A source's part in the clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// A server's name, or `hypervisor`.
    pub name: String,
    /// Its operator (decision 0207), or the hypervisor's kind; none where
    /// it is not known.
    pub operator: Option<String>,
    /// Where it stands.
    pub state: State,
    /// Its offset, in nanoseconds, where measured.
    pub offset: Option<i64>,
    /// Its uncertainty, in nanoseconds, where measured.
    pub uncertainty: Option<i64>,
    /// Why it stands where it does, where something went wrong: the
    /// refusal of its key exchange, a packet it sent that was not proven.
    pub reason: Option<String>,
}

/// Where a source stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Among those that agree, and so keeping the clock.
    Agreeing,
    /// Answering, but outside the interval the majority agrees on.
    Outvoted,
    /// Answering, but not synchronised itself.
    Unsynchronised,
    /// Not answering, or not with anything proven.
    Unreached,
}

impl State {
    /// Every state, in the order the interface names them.
    pub const EVERY: [Self; 4] = [
        Self::Agreeing,
        Self::Outvoted,
        Self::Unsynchronised,
        Self::Unreached,
    ];

    /// The word the interface writes it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Agreeing => "agreeing",
            Self::Outvoted => "outvoted",
            Self::Unsynchronised => "unsynchronised",
            Self::Unreached => "unreached",
        }
    }
}

impl Synchronisation {
    /// The synchronisation as `atomos-time status` prints it, one fact a
    /// line, a source's after its key: for a person and for the claims,
    /// which read a line of it. A reason is said last on its line, its
    /// control characters as spaces.
    ///
    /// ```text
    /// # atomos-time status (decision 0207)
    /// clock synchronised
    /// offset -123456
    /// uncertainty 456789
    /// quorum 2
    /// stratum 2
    /// reference c0000201
    /// root-delay 12000000
    /// root-dispersion 3000000
    /// updated 1766400000123456789
    /// leap none
    /// trusted 1766400000123456789 42000000000
    /// jumped no
    /// source ptbtime1.ptb.de ptb.de agreeing 12000 300000
    /// source sth1.nts.netnod.se netnod.se unreached - - no answer to the key exchange
    /// source 192.0.2.1 - agreeing 15000 310000
    /// source hypervisor kvm agreeing 1000 2000
    /// ```
    ///
    /// `-` is none known; `reference` is eight hexadecimal digits;
    /// `trusted` the wall clock's nanoseconds since 1970 and the boot's
    /// since the boot, read together as the last trusted moment was.
    #[must_use]
    pub fn written(&self) -> String {
        let mut out = String::from("# atomos-time status (decision 0207)\n");
        let _ = write!(out, "clock {}", self.standing.word());
        if let Standing::Unsettable { reason } = &self.standing {
            let _ = write!(out, " {}", printable(reason));
        }
        out.push('\n');
        let _ = writeln!(out, "offset {}", known(self.offset));
        let _ = writeln!(out, "uncertainty {}", known(self.uncertainty));
        let _ = writeln!(out, "quorum {}", self.quorum);
        let _ = writeln!(out, "stratum {}", self.stratum);
        let _ = writeln!(out, "reference {:08x}", self.reference);
        let _ = writeln!(out, "root-delay {}", known(self.root_delay));
        let _ = writeln!(out, "root-dispersion {}", known(self.root_dispersion));
        let _ = writeln!(out, "updated {}", known(self.updated));
        let _ = writeln!(out, "leap {}", self.leap.word());
        match self.trusted {
            Some(moment) => {
                let _ = writeln!(out, "trusted {} {}", moment.realtime, moment.boottime);
            }
            None => out.push_str("trusted -\n"),
        }
        let _ = writeln!(out, "jumped {}", if self.jumped { "yes" } else { "no" });
        for source in &self.sources {
            let _ = write!(
                out,
                "source {} {} {} {} {}",
                printable(&source.name),
                source.operator.as_deref().map_or("-".into(), printable),
                source.state.word(),
                known(source.offset),
                known(source.uncertainty)
            );
            if let Some(reason) = &source.reason {
                let _ = write!(out, " {}", printable(reason));
            }
            out.push('\n');
        }
        out
    }
}

/// `text` with its control characters as spaces: one line, whatever it
/// holds.
fn printable(text: &str) -> String {
    text.chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect()
}

/// A time as the status is printed: its nanoseconds, or `-`.
fn known(value: Option<i64>) -> String {
    value.map_or_else(|| "-".to_owned(), |value| value.to_string())
}

#[cfg(test)]
mod tests {
    use std::path::{Component, Path};

    use super::{BootMoment, CONFIGURATION, LeapSecond, Source, Standing, State, Synchronisation};

    #[test]
    fn the_configuration_lies_in_atomos_s_own_directory_as_yaml() {
        let path = Path::new(CONFIGURATION);
        assert!(path.starts_with("/etc/atomos"), "{CONFIGURATION}");
        assert!(
            path.components()
                .skip(1)
                .all(|component| matches!(component, Component::Normal(_))),
            "{CONFIGURATION}"
        );
        assert_eq!(
            path.extension().and_then(|extension| extension.to_str()),
            Some("yaml")
        );
    }

    /// Requirement: decision 0319 -- the interface is named from atomos's
    /// namespace, its description's file and its socket by that name.
    /// Technique: the one case. Oracle: the namespace's macros, and the
    /// description's own `interface` line.
    #[test]
    fn the_interface_its_file_and_its_socket_bear_the_namespace_s_name() {
        assert_eq!(super::INTERFACE, atomos_namespace::reverse_domain!("Time"));
        assert!(
            super::DESCRIPTION.contains(&format!("\ninterface {}\n", super::INTERFACE)),
            "{}",
            super::DESCRIPTION
        );
        assert_eq!(
            super::SOCKET,
            format!("/run/atomos-time/{}", super::INTERFACE)
        );
        assert_eq!(super::STATUS, format!("{}.Status", super::INTERFACE));
        assert_eq!(super::WATCH, format!("{}.Watch", super::INTERFACE));
    }

    /// A synchronised clock of two servers and the hypervisor's.
    pub(crate) fn synchronised() -> Synchronisation {
        Synchronisation {
            standing: Standing::Synchronised,
            offset: Some(-123_456),
            uncertainty: Some(456_789),
            quorum: 2,
            stratum: 2,
            reference: 0xc000_0201,
            root_delay: Some(12_000_000),
            root_dispersion: Some(3_000_000),
            updated: Some(1_766_400_000_123_456_789),
            leap: LeapSecond::None,
            trusted: Some(BootMoment {
                realtime: 1_766_400_000_123_456_789,
                boottime: 42_000_000_000,
            }),
            jumped: false,
            sources: vec![
                Source {
                    name: "ptbtime1.ptb.de".to_owned(),
                    operator: Some("ptb.de".to_owned()),
                    state: State::Agreeing,
                    offset: Some(12_000),
                    uncertainty: Some(300_000),
                    reason: None,
                },
                Source {
                    name: "sth1.nts.netnod.se".to_owned(),
                    operator: Some("netnod.se".to_owned()),
                    state: State::Unreached,
                    offset: None,
                    uncertainty: None,
                    reason: Some("no answer to the key exchange".to_owned()),
                },
                Source {
                    name: "192.0.2.1".to_owned(),
                    operator: None,
                    state: State::Agreeing,
                    offset: Some(15_000),
                    uncertainty: Some(310_000),
                    reason: None,
                },
                Source {
                    name: "hypervisor".to_owned(),
                    operator: Some("kvm".to_owned()),
                    state: State::Agreeing,
                    offset: Some(1000),
                    uncertainty: Some(2000),
                    reason: None,
                },
            ],
        }
    }

    #[test]
    fn a_synchronisation_is_printed_one_fact_a_line_as_its_documentation_shows() {
        assert_eq!(
            synchronised().written(),
            "# atomos-time status (decision 0207)\n\
             clock synchronised\n\
             offset -123456\n\
             uncertainty 456789\n\
             quorum 2\n\
             stratum 2\n\
             reference c0000201\n\
             root-delay 12000000\n\
             root-dispersion 3000000\n\
             updated 1766400000123456789\n\
             leap none\n\
             trusted 1766400000123456789 42000000000\n\
             jumped no\n\
             source ptbtime1.ptb.de ptb.de agreeing 12000 300000\n\
             source sth1.nts.netnod.se netnod.se unreached - - no answer to the key exchange\n\
             source 192.0.2.1 - agreeing 15000 310000\n\
             source hypervisor kvm agreeing 1000 2000\n"
        );
    }

    #[test]
    fn a_clock_nothing_is_known_of_is_unset_and_of_stratum_sixteen() {
        let unknown = Synchronisation::default();
        assert_eq!(unknown.standing, Standing::Unset);
        assert_eq!(unknown.stratum, 16);
        assert_eq!(
            unknown.written(),
            "# atomos-time status (decision 0207)\nclock unset\noffset -\nuncertainty -\nquorum \
             0\nstratum 16\nreference 00000000\nroot-delay -\nroot-dispersion -\nupdated -\nleap \
             none\ntrusted -\njumped no\n"
        );
        // A boot whose clock jumped says so, whatever else is known.
        let jumped = Synchronisation {
            jumped: true,
            ..Synchronisation::default()
        };
        assert!(jumped.written().ends_with("trusted -\njumped yes\n"));
    }

    #[test]
    fn every_standing_and_reason_is_printed_on_one_line_whatever_it_holds() {
        for (standing, line) in [
            (Standing::Unset, "clock unset\n"),
            (Standing::Holdover, "clock holdover\n"),
            (
                Standing::Unsettable {
                    reason: "no server\nto ask".to_owned(),
                },
                "clock unsettable no server to ask\n",
            ),
        ] {
            let mut said = synchronised();
            said.standing = standing;
            said.sources[1].reason = Some("a\tline\rcut".to_owned());
            said.sources[0].name = "a\nname".to_owned();
            let written = said.written();
            assert!(written.contains(line), "{written}");
            assert!(
                written.contains("\nsource a name ptb.de agreeing"),
                "{written}"
            );
            assert!(written.contains(" a line cut\n"), "{written}");
        }
        for leap in LeapSecond::EVERY {
            let said = Synchronisation {
                leap,
                ..Synchronisation::default()
            };
            assert!(
                said.written()
                    .contains(&format!("\nleap {}\n", leap.word()))
            );
        }
    }
}
