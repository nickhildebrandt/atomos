// SPDX-License-Identifier: Apache-2.0

//! Every line the test daemon says on its console (`docs/boot/testd.md`,
//! "What it says"), as one type: [`Said`], a variant for each kind of line,
//! and each kind's one writer beside its one reader.
//!
//! ```text
//! TESTD summary 41 answered, 1 failed, 45 elsewhere, 1 unbuilt, 0 unjudged
//! TESTD probed round 2
//! TESTD nothing<TAB>/usr/lib/atomos/expectations could not be read
//! TESTD broke ssh:reachable/private
//! TESTD broken failed system:hostname/live [hostname:4]<TAB>why<TAB>took=212
//! TESTD full pool data at /srv/home 1006632960
//! TESTD room watched data
//! TESTD memory unit unbound.service 20971520
//! TESTD tracked 212 167772
//! ```
//!
//! (each `<TAB>` a tab)
//! A line begins with [`PREFIX`], then `probed ` where the prober says it,
//! then the word of its kind and what the kind says. Every field a program's
//! output may fill -- a why, a place, a name, what a command was asked of --
//! is in the one escape of a table's column, as a field of the claims file
//! is (`atomos_tsv::escape`): a tab in a command's output would otherwise read as the tab before a field of its
//! own, and a line break in it would end the line.
//!
//! Each line stands anywhere on a line of a serial console, after what the
//! kernel or the journal put before it, and may end in the carriage return a
//! console adds; it is read from the first `TESTD ` on it, as an answer is
//! ([`Answer::read`]). The mark of the journal ([`Marked`]) and a coverage
//! answer's frame ([`Coverage`]) are read on the daemon's transcript, where
//! each line is one the daemon said on its own line: they begin with
//! `TESTD ` and end where the line ends, no other writer's words before them
//! or in them (roadmap M0.648). The daemon that writes each and every reader --
//! `atomos test`, and the acceptance and QEMU tests -- hold it by this one
//! definition (§5d rule 28).

use std::fmt::Write as _;

use crate::answer::{Answer, PREFIX, Speaker, Taken, decimal, following, spoken};
use crate::early::Early;
use crate::measured::Measured;
use crate::network_state::{Network, Probed};

/// One line the daemon says, of whichever kind it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    /// An answer to one claim ([`Answer`]).
    Answer(Answer),
    /// How a round came out, its last line ([`Summary`]).
    Summary(Summary),
    /// A round asked on the daemon's line begins ([`Round`]).
    Round(Round),
    /// Nothing could be asked, and why ([`Nothing`]).
    Nothing(Nothing),
    /// A line of the claims file that could not be read ([`Unreadable`]).
    Unreadable(Unreadable),
    /// The machine starts again, or could not ([`Rebooting`]).
    Rebooting(Rebooting),
    /// What came of a command on the daemon's line ([`Reply`]).
    Reply(Reply),
    /// How one claim came out of being broken ([`Broken`]).
    Broken(Broken),
    /// How the breaking run came out, its last line ([`BrokenSummary`]).
    BrokenSummary(BrokenSummary),
    /// A place filled, or the filling done ([`Full`]).
    Full(Full),
    /// A step of a filled pool's room watch ([`Room`]).
    Room(Room),
    /// What a part of the machine held ([`Memory`]).
    Memory(Memory),
    /// How full the kernel's connection table is ([`Tracked`]).
    Tracked(Tracked),
    /// A line of a service's coverage answer, in its frame ([`Coverage`]).
    Coverage(Coverage),
    /// The prober stands on every wire, waiting for the machine
    /// ([`STANDING`]).
    Standing,
    /// An access point the daemon stands for, stood up or not
    /// ([`AccessPoint`]).
    AccessPoint(AccessPoint),
    /// A reading of what coming up took ([`Measured`]): one that reads
    /// whole, as a garbled one is none of the kinds'.
    Measured(Measured),
    /// What the machine's network holds ([`Network`]).
    Network(Network),
    /// The prober's own state beside a failure ([`Probed`]).
    Probed(Probed),
    /// The machine's early bound of tasks, or why it was not read
    /// ([`Early`]).
    Early(Early),
    /// Where the journal ends kept for a test's steps, or why not
    /// ([`Marked`]).
    Marked(Marked),
}

impl Said {
    /// The line that says it, without its newline.
    #[must_use]
    pub fn written(&self) -> String {
        match self {
            Self::Answer(answer) => answer.written(),
            Self::Summary(summary) => summary.written(),
            Self::Round(round) => round.written(),
            Self::Nothing(nothing) => nothing.written(),
            Self::Unreadable(unreadable) => unreadable.written(),
            Self::Rebooting(rebooting) => rebooting.written(),
            Self::Reply(reply) => reply.written(),
            Self::Broken(broken) => broken.written(),
            Self::BrokenSummary(summary) => summary.written(),
            Self::Full(full) => full.written(),
            Self::Room(room) => room.written(),
            Self::Memory(memory) => memory.written(),
            Self::Tracked(tracked) => tracked.written(),
            Self::Coverage(coverage) => coverage.written(),
            Self::Standing => format!("{PREFIX}{STANDING}"),
            Self::AccessPoint(point) => point.written(),
            Self::Measured(measured) => measured.written(),
            Self::Network(network) => network.written(),
            Self::Probed(probed) => probed.written(),
            Self::Early(early) => early.written(),
            Self::Marked(marked) => marked.written(),
        }
    }

    /// What `line` says, from the first `TESTD ` on it, where it is a line
    /// of one of the daemon's kinds: none for any other line, or one cut
    /// short or garbled. No two kinds read the same line.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        Answer::read(line)
            .map(Self::Answer)
            .or_else(|| Summary::read(line).map(Self::Summary))
            .or_else(|| Round::read(line).map(Self::Round))
            .or_else(|| Nothing::read(line).map(Self::Nothing))
            .or_else(|| Unreadable::read(line).map(Self::Unreadable))
            .or_else(|| Rebooting::read(line).map(Self::Rebooting))
            .or_else(|| Reply::read(line).map(Self::Reply))
            .or_else(|| Broken::read(line).map(Self::Broken))
            .or_else(|| BrokenSummary::read(line).map(Self::BrokenSummary))
            .or_else(|| Full::read(line).map(Self::Full))
            .or_else(|| Room::read(line).map(Self::Room))
            .or_else(|| Memory::read(line).map(Self::Memory))
            .or_else(|| Tracked::read(line).map(Self::Tracked))
            .or_else(|| Coverage::read(from_the_first(line)?).map(Self::Coverage))
            .or_else(|| (machine(line)? == STANDING).then_some(Self::Standing))
            .or_else(|| AccessPoint::read(line).map(Self::AccessPoint))
            .or_else(|| {
                Measured::read(from_the_first(line)?)?
                    .ok()
                    .map(Self::Measured)
            })
            .or_else(|| Network::read(line).map(Self::Network))
            .or_else(|| Probed::read(line).map(Self::Probed))
            .or_else(|| Early::read(line).map(Self::Early))
            .or_else(|| Marked::read(from_the_first(line)?).map(Self::Marked))
    }
}

/// The word of the line that answers `mark`.
const MARKED: &str = "marked";

/// Where the journal ends, kept by the daemon for a test's steps -- what a
/// step's `journal` asked after it reads the lines logged since (decision
/// 0277 §3) -- or why it could not be read, after a tab.
///
/// ```text
/// TESTD marked
/// TESTD marked<TAB>journalctl said no
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marked {
    /// Why the journal's end could not be read, where it could not.
    pub why: Option<String>,
}

impl Marked {
    /// What came of the mark: kept, or why not.
    #[must_use]
    pub fn new(came: Result<(), String>) -> Self {
        Self { why: came.err() }
    }

    /// The line that says it.
    #[must_use]
    pub fn written(&self) -> String {
        match &self.why {
            None => format!("{PREFIX}{MARKED}"),
            Some(why) => format!("{PREFIX}{MARKED}\t{}", atomos_tsv::escape(why)),
        }
    }

    /// The mark `line`, a line the daemon said on its own line, says,
    /// where it says one ([`own_line`]).
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let rest = own_line(line)?.strip_prefix(MARKED)?;
        if rest.is_empty() {
            return Some(Self { why: None });
        }
        Some(Self {
            why: Some(unescaped(rest.strip_prefix('\t')?)?),
        })
    }
}

/// What the prober says once it stands on every wire, after [`PREFIX`]:
/// the machine may come up.
pub const STANDING: &str = "probing: on every wire, waiting for the machine";

/// `field` as it was before the one escape of a table's column: none
/// where it holds an escape that is none of the four, so that a line
/// garbled there reads as no line of any kind rather than as another.
fn unescaped(field: &str) -> Option<String> {
    atomos_tsv::unescape(field)
        .ok()
        .map(std::borrow::Cow::into_owned)
}

/// What `line` says after [`PREFIX`] where the daemon inside the machine
/// says it.
fn machine(line: &str) -> Option<&str> {
    match spoken(line)? {
        (Speaker::Machine, rest) => Some(rest),
        (Speaker::Prober | Speaker::Run, _) => None,
    }
}

/// `line` from its first [`PREFIX`] on, the carriage return a console
/// ends it with taken off: where [`Said::read`] reads a kind read on its
/// own line alone ([`own_line`]) on a line a console carried.
fn from_the_first(line: &str) -> Option<&str> {
    let line = line.trim_end_matches('\r');
    line.find(PREFIX).map(|at| &line[at..])
}

/// What `line` says after [`PREFIX`], where it begins with it: a line the
/// daemon said on its own line, read whole as its transcript carries it
/// (roadmap M0.648) -- a carriage return a part of it, and a line another
/// writer's words stand before none.
fn own_line(line: &str) -> Option<&str> {
    line.strip_prefix(PREFIX)
}

/// What `line` says after `speaker`'s prefix and `word` and a space: the
/// one way every kind with a word of its own is told apart, the network's
/// lines' ([`crate::network_state`]) among them.
pub(crate) fn after<'a>(line: &'a str, speaker: Speaker, word: &str) -> Option<&'a str> {
    following(line, speaker.prefix())?
        .strip_prefix(word)?
        .strip_prefix(' ')
}

/// `counts`, each followed by its word of `words`, apart by `, `.
fn counted<const N: usize>(counts: [usize; N], words: [&str; N]) -> String {
    counts
        .iter()
        .zip(words)
        .map(|(count, word)| format!("{count} {word}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The counts `text` says, as [`counted`] writes them with `words`: each
/// once, in their order, and nothing else.
fn counts<const N: usize>(text: &str, words: [&str; N]) -> Option<[usize; N]> {
    let mut parts = text.split(", ");
    let mut counts = [0; N];
    for (count, word) in counts.iter_mut().zip(words) {
        let (number_of, said) = parts.next()?.split_once(' ')?;
        (said == word).then_some(())?;
        *count = decimal(number_of)?;
    }
    parts.next().is_none().then_some(counts)
}

/// An id as a claims file holds it, and as a line says it before its
/// origin: something, and no space or control character in it.
fn an_id(id: &str) -> bool {
    !id.is_empty()
        && !id
            .chars()
            .any(|character| character == ' ' || character.is_control())
}

/// The word of a summary.
const SUMMARY: &str = "summary";

/// What the daemon inside the machine counts in its summary, in order.
const MACHINE_COUNTS: [&str; 5] = ["answered", "failed", "elsewhere", "unbuilt", "unjudged"];

/// What the prober counts in its summary, in order.
const PROBER_COUNTS: [&str; 2] = ["answered", "failed"];

/// How a round came out: its last line, after every answer of it.
///
/// ```text
/// TESTD summary 41 answered, 1 failed, 45 elsewhere, 1 unbuilt, 0 unjudged
/// TESTD probed summary 45 answered, 1 failed
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Summary {
    /// The daemon inside the machine's.
    Machine {
        /// The claims that held.
        answered: usize,
        /// The claims that failed, each line of the claims file it could
        /// not read among them.
        failed: usize,
        /// The claims asked elsewhere.
        elsewhere: usize,
        /// The claims about what is not built.
        unbuilt: usize,
        /// The claims not judged.
        unjudged: usize,
    },
    /// The prober's.
    Prober {
        /// The claims it asked that did not fail.
        answered: usize,
        /// The claims it asked that failed.
        failed: usize,
    },
}

impl Summary {
    /// Who said it.
    #[must_use]
    pub const fn speaker(&self) -> Speaker {
        match self {
            Self::Machine { .. } => Speaker::Machine,
            Self::Prober { .. } => Speaker::Prober,
        }
    }

    /// The line that says it.
    #[must_use]
    pub fn written(&self) -> String {
        let counts = match *self {
            Self::Machine {
                answered,
                failed,
                elsewhere,
                unbuilt,
                unjudged,
            } => counted(
                [answered, failed, elsewhere, unbuilt, unjudged],
                MACHINE_COUNTS,
            ),
            Self::Prober { answered, failed } => counted([answered, failed], PROBER_COUNTS),
        };
        format!("{}{SUMMARY} {counts}", self.speaker().prefix())
    }

    /// Whether `line` is `speaker`'s summary, its counts read or not: the
    /// last line of a round, which another writer on the console -- the
    /// kernel, the journal -- may break into after its word
    /// (`docs/boot/testd.md`), and which ends the round all the same.
    #[must_use]
    pub fn ends(line: &str, speaker: Speaker) -> bool {
        after(line, speaker, SUMMARY).is_some()
    }

    /// The summary `line` says, where it says one whole: every count of its
    /// speaker's, in its order.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let (speaker, rest) = spoken(line)?;
        let rest = rest.strip_prefix(SUMMARY)?.strip_prefix(' ')?;
        match speaker {
            Speaker::Machine => counts(rest, MACHINE_COUNTS).map(
                |[answered, failed, elsewhere, unbuilt, unjudged]| Self::Machine {
                    answered,
                    failed,
                    elsewhere,
                    unbuilt,
                    unjudged,
                },
            ),
            Speaker::Prober => counts(rest, PROBER_COUNTS)
                .map(|[answered, failed]| Self::Prober { answered, failed }),
            // The run says no summary of its own.
            Speaker::Run => None,
        }
    }
}

/// The word of a round's first line.
const ROUND: &str = "round";

/// A round asked on the daemon's line begins: `TESTD round 2`, counted from
/// the start's first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Round {
    /// Who asks it.
    pub speaker: Speaker,
    /// Which round it is.
    pub round: u64,
}

impl Round {
    /// The line that says it.
    #[must_use]
    pub fn written(&self) -> String {
        format!("{}{ROUND} {}", self.speaker.prefix(), self.round)
    }

    /// The round `line` begins, where it begins one.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let (speaker, rest) = spoken(line)?;
        let round = decimal(rest.strip_prefix(ROUND)?.strip_prefix(' ')?)?;
        Some(Self { speaker, round })
    }
}

/// The word of a line that says nothing could be asked, and its tab.
const NOTHING: &str = "nothing\t";

/// Nothing could be asked at all -- a claims file the daemon could not
/// open, wires the prober could not stand on -- and why: a last line as
/// much as a summary is.
///
/// ```text
/// TESTD nothing<TAB>/usr/lib/atomos/expectations could not be read
/// TESTD probed nothing<TAB>private: no card has the address 52:54:00:a1:00:01
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nothing {
    /// Who could ask nothing.
    pub speaker: Speaker,
    /// Why.
    pub why: String,
}

impl Nothing {
    /// The line that says it.
    #[must_use]
    pub fn written(&self) -> String {
        format!(
            "{}{NOTHING}{}",
            self.speaker.prefix(),
            atomos_tsv::escape(&self.why)
        )
    }

    /// What `line` says could not be asked, where it says so.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let (speaker, rest) = spoken(line)?;
        let why = unescaped(rest.strip_prefix(NOTHING)?)?;
        Some(Self { speaker, why })
    }
}

/// What a line of the claims file that could not be read begins with,
/// after [`PREFIX`], before its number.
const UNREADABLE: &str = "failed <line ";

/// A line of the claims file the daemon could not read, a failure of its
/// own: `TESTD failed <line 7>` and why after a tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreadable {
    /// Which line, counted from one.
    pub line: usize,
    /// What is wrong with it.
    pub why: String,
}

impl Unreadable {
    /// The line that says it.
    #[must_use]
    pub fn written(&self) -> String {
        format!(
            "{PREFIX}{UNREADABLE}{}>\t{}",
            self.line,
            atomos_tsv::escape(&self.why)
        )
    }

    /// The line of the claims file `line` says could not be read, where it
    /// says so.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let (number_of, why) = machine(line)?.strip_prefix(UNREADABLE)?.split_once(">\t")?;
        Some(Self {
            line: decimal(number_of)?,
            why: unescaped(why)?,
        })
    }
}

/// The word of a line that says the machine starts again.
const REBOOTING: &str = "rebooting";

/// What follows [`REBOOTING`] where the machine could not start again,
/// before why.
const NOT_REBOOTED: &str = " failed\t";

/// The machine is started again, as `reboot` on the daemon's line asks --
/// said first, as nothing is after -- or why it could not be.
///
/// ```text
/// TESTD rebooting
/// TESTD rebooting failed<TAB>Failed to connect to bus
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rebooting {
    /// It starts again.
    Begun,
    /// It could not, and why.
    Failed(String),
}

impl Rebooting {
    /// The line that says it.
    #[must_use]
    pub fn written(&self) -> String {
        match self {
            Self::Begun => format!("{PREFIX}{REBOOTING}"),
            Self::Failed(why) => format!(
                "{PREFIX}{REBOOTING}{NOT_REBOOTED}{}",
                atomos_tsv::escape(why)
            ),
        }
    }

    /// What `line` says of starting the machine again, where it says it.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let rest = machine(line)?.strip_prefix(REBOOTING)?;
        if rest.is_empty() {
            return Some(Self::Begun);
        }
        rest.strip_prefix(NOT_REBOOTED)
            .and_then(|why| unescaped(why).map(Self::Failed))
    }
}

/// A command on the daemon's line that a [`Reply`] answers: the word the
/// reply begins with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Act {
    /// `broke <id>`: the claim broken, as the breaking run breaks it.
    Broke,
    /// `mended <id>`: the claim mended, once broken.
    Mended,
    /// `quorum whole`: whether the other voters keep the quorum without
    /// this server's.
    Quorum,
    /// `air on` or `air off`: the access points put on the air, or taken
    /// off it.
    Air,
    /// `way <address> <device>`: which way out the address is reached by.
    Way,
    /// The prober's `gone <service>`: what it serves of the world taken
    /// away.
    Gone,
    /// The prober's `back <service>`: what it serves of the world given
    /// back.
    Back,
    /// The prober's `at <network> <address>`: the machine followed to an
    /// address of its own.
    At,
    /// The prober's `lease <carrier>`: its leases from then on carrying
    /// the carrier's routes, or none for [`crate::answer::PLAIN`], once the
    /// machine renewed its lease ([`crate::answer::LEASE`]).
    Lease,
    /// `restarted <unit>`: the unit restarted, as `systemctl restart`
    /// restarts it -- an act among a test's steps (decision 0277 §3).
    Restarted,
    /// `ready <unit>`: the unit's start waited for until systemd says it
    /// started ([`crate::answer::READY`], decision 0148, amended
    /// 2026-12-27).
    Ready,
    /// `reloaded <name>`: the resolver reloaded, and whether it answers
    /// the name after the reload as before it
    /// (`networks:lease_names_reloaded`).
    Reloaded,
    /// `unruled <network> <rule>`: a rule of a network that is no way out
    /// taken away alone (the study leasewayout's breakers).
    Unruled,
    /// `unrouted <network>`: the route a network's profile adds itself
    /// taken away.
    Unrouted,
    /// `ruled <network>`: the network's profile brought up again, its
    /// rules with it.
    Ruled,
    /// `upped-first <network>`: the network's profile brought up before the
    /// way out's.
    UppedFirst,
}

impl Act {
    /// Every one there is.
    pub const ALL: [Self; 16] = [
        Self::Broke,
        Self::Mended,
        Self::Quorum,
        Self::Air,
        Self::Way,
        Self::Gone,
        Self::Back,
        Self::At,
        Self::Lease,
        Self::Restarted,
        Self::Ready,
        Self::Reloaded,
        Self::Unruled,
        Self::Unrouted,
        Self::Ruled,
        Self::UppedFirst,
    ];

    /// The word its reply begins with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Broke => "broke",
            Self::Mended => "mended",
            Self::Quorum => "quorum",
            Self::Air => "air",
            Self::Way => "way",
            Self::Gone => "gone",
            Self::Back => "back",
            Self::At => "at",
            Self::Lease => crate::answer::LEASE,
            Self::Restarted => "restarted",
            Self::Ready => crate::answer::READY,
            Self::Reloaded => "reloaded",
            Self::Unruled => "unruled",
            Self::Unrouted => "unrouted",
            Self::Ruled => "ruled",
            Self::UppedFirst => "upped-first",
        }
    }

    /// Who replies: the prober to what it serves and where it stands, the
    /// daemon inside the machine to every other.
    #[must_use]
    pub const fn speaker(self) -> Speaker {
        match self {
            Self::Gone | Self::Back | Self::At | Self::Lease => Speaker::Prober,
            Self::Broke
            | Self::Mended
            | Self::Quorum
            | Self::Air
            | Self::Way
            | Self::Restarted
            | Self::Ready
            | Self::Reloaded
            | Self::Unruled
            | Self::Unrouted
            | Self::Ruled
            | Self::UppedFirst => Speaker::Machine,
        }
    }

    /// The one `word` names, said by `speaker`, where it names one.
    #[must_use]
    pub fn named(speaker: Speaker, word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|act| act.word() == word && act.speaker() == speaker)
    }
}

/// What came of a command on the daemon's line: its word, what it was
/// asked of -- and, where nothing was done, why after a tab.
///
/// ```text
/// TESTD broke ssh:reachable/private
/// TESTD mended dns:x<TAB>it is not broken
/// TESTD way 9.9.9.9 lte
/// TESTD probed at external 203.0.113.3
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// The command it answers.
    pub act: Act,
    /// What it was asked of: a claim's id, `whole`, `on` or `off`, a
    /// service; the address and the device it is reached by, for
    /// [`Act::Way`]; the network and the address, for [`Act::At`].
    pub subject: String,
    /// Why nothing was done, where nothing was.
    pub why: Option<String>,
}

impl Reply {
    /// What came of `act` on `subject`: done, or why not.
    #[must_use]
    pub fn new(act: Act, subject: &str, came: Result<(), String>) -> Self {
        Self {
            act,
            subject: subject.to_owned(),
            why: came.err(),
        }
    }

    /// The line that says it.
    #[must_use]
    pub fn written(&self) -> String {
        let mut out = format!(
            "{}{} {}",
            self.act.speaker().prefix(),
            self.act.word(),
            atomos_tsv::escape(&self.subject)
        );
        if let Some(why) = &self.why {
            out.push('\t');
            out.push_str(&atomos_tsv::escape(why));
        }
        out
    }

    /// The reply `line` says, where it says one.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let (speaker, rest) = spoken(line)?;
        let (word, rest) = rest.split_once(' ')?;
        let act = Act::named(speaker, word)?;
        let (subject, why) = match rest.split_once('\t') {
            Some((subject, why)) => (subject, Some(unescaped(why)?)),
            None => (rest, None),
        };
        Some(Self {
            act,
            subject: unescaped(subject)?,
            why,
        })
    }
}

/// The word of the breaking run's lines.
const BROKEN: &str = "broken";

/// What follows a breaking run's line's why, before how long it took.
const TOOK: &str = "took=";

/// What follows how long a breaking run's claim took, before when it was
/// judged.
const AT: &str = "at=";

/// How a claim came out of being broken, asked, mended and asked again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Outcome {
    /// It failed while broken and held again once mended: as it should.
    Failed,
    /// It held while broken: it proves nothing.
    Held,
    /// It failed while broken, but not as the fault it planted makes it
    /// fail: it shows nothing of its breaker, and the claim stays unproven
    /// (M3.226).
    Unproven,
    /// It did not hold again once mended, or could not be broken: the
    /// breaker is wrong.
    Unmended,
    /// It has no breaker.
    None,
    /// It did not hold before anything was broken -- failed, or not judged
    /// -- as the boot that breaks answered it: `atomos test` says it of the
    /// claims it does not break, a red of its own.
    Unheld,
    /// It was not judged as the boot that breaks answered it, before
    /// anything was broken -- what came before it left the machine unfit to
    /// judge it: no pass, a red of its own as [`Outcome::Unheld`] is.
    Unjudged,
}

impl Outcome {
    /// Every one there is.
    pub const ALL: [Self; 7] = [
        Self::Failed,
        Self::Held,
        Self::Unproven,
        Self::Unmended,
        Self::None,
        Self::Unheld,
        Self::Unjudged,
    ];

    /// The word the line says it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Held => "held",
            Self::Unproven => "unproven",
            Self::Unmended => "unmended",
            Self::None => "none",
            Self::Unheld => "unheld",
            Self::Unjudged => "unjudged",
        }
    }

    /// The one `word` names, where it names one.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|outcome| outcome.word() == word)
    }
}

/// How one claim came out of the breaking run (Q-230): the outcome, the
/// claim and its origin, why after a tab, after another how long it took,
/// after it what the machine's host took meanwhile where the line says it
/// ([`Taken::written`], roadmap M0.649), and last, where the line says it,
/// when it was judged (roadmap M0.268).
///
/// ```text
/// TESTD broken failed system:hostname/live [hostname:4]<TAB>nothing matched "gw01"<TAB>took=212<TAB>at=1798134594123
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Broken {
    /// How it came out.
    pub outcome: Outcome,
    /// The claim's id, which holds no space.
    pub id: String,
    /// Where in the configuration it came from, as the claims file says
    /// it.
    pub origin: String,
    /// Why: what it found while broken, why it is wrong, or why it has no
    /// breaker -- a script and what it said, over many lines, among it.
    pub why: String,
    /// How long breaking, asking, mending and asking again took, in whole
    /// milliseconds.
    pub took: u64,
    /// What the machine's host took while it was asked, where the line
    /// says it: held or unmended on a virtual machine.
    pub taken: Option<Taken>,
    /// When it was judged, in milliseconds since the Unix epoch by the
    /// sayer's clock, where the line says it.
    pub at: Option<u64>,
}

impl Broken {
    /// The line that says it.
    ///
    /// An id must hold no space or control character and an origin no
    /// control character, as no claim's does: one that does is written all
    /// the same and does not read back as itself.
    #[must_use]
    pub fn written(&self) -> String {
        let mut line = format!(
            "{PREFIX}{BROKEN} {} {} [{}]\t{}\t{TOOK}{}",
            self.outcome.word(),
            self.id,
            self.origin,
            atomos_tsv::escape(&self.why),
            self.took
        );
        if let Some(taken) = self.taken {
            let _ = write!(line, "\t{}", taken.written());
        }
        if let Some(at) = self.at {
            let _ = write!(line, "\t{AT}{at}");
        }
        line
    }

    /// How `line` says a claim came out of being broken, where it says it
    /// whole.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let rest = after(line, Speaker::Machine, BROKEN)?;
        let (word, rest) = rest.split_once(' ')?;
        let outcome = Outcome::named(word)?;
        let (claim, fields) = rest.split_once('\t')?;
        let (id, origin) = claim.split_once(" [")?;
        let origin = origin.strip_suffix(']')?;
        let (why, timed) = fields.split_once('\t')?;
        let (timed, at) = match timed.rsplit_once('\t') {
            Some((before, at)) if at.starts_with(AT) => {
                (before, Some(decimal(at.strip_prefix(AT)?)?))
            }
            _ => (timed, None),
        };
        let (took, taken) =
            Taken::ending(timed).map_or((timed, None), |(took, taken)| (took, Some(taken)));
        if !an_id(id) || origin.chars().any(char::is_control) {
            return None;
        }
        Some(Self {
            outcome,
            id: id.to_owned(),
            origin: origin.to_owned(),
            why: unescaped(why)?,
            took: decimal(took.strip_prefix(TOOK)?)?,
            taken,
            at,
        })
    }
}

/// What the breaking run counts in its summary, in order.
const BROKEN_COUNTS: [&str; 3] = ["failed as they should", "did not", "without a breaker"];

/// How the breaking run came out: its last line.
///
/// ```text
/// TESTD broken summary 61 failed as they should, 2 did not, 30 without a breaker
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrokenSummary {
    /// The claims that failed while broken and held again once mended.
    pub failed: usize,
    /// The claims that held while broken or were not mended.
    pub wrong: usize,
    /// The claims with no breaker.
    pub none: usize,
}

impl BrokenSummary {
    /// The line that says it.
    #[must_use]
    pub fn written(&self) -> String {
        format!(
            "{PREFIX}{BROKEN} {SUMMARY} {}",
            counted([self.failed, self.wrong, self.none], BROKEN_COUNTS)
        )
    }

    /// Whether `line` is the breaking run's summary, its counts read or
    /// not, as [`Summary::ends`] says a round's.
    #[must_use]
    pub fn ends(line: &str) -> bool {
        after(line, Speaker::Machine, BROKEN)
            .and_then(|rest| rest.strip_prefix(SUMMARY))
            .is_some_and(|rest| rest.starts_with(' '))
    }

    /// The breaking run's summary `line` says, where it says it whole.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let rest = after(line, Speaker::Machine, BROKEN)?
            .strip_prefix(SUMMARY)?
            .strip_prefix(' ')?;
        let [failed, wrong, none] = counts(rest, BROKEN_COUNTS)?;
        Some(Self {
            failed,
            wrong,
            none,
        })
    }
}

/// The word of the lines that say each place filled.
const FULL: &str = "full";

/// What says every place was filled, after [`FULL`] and a space.
const FILLED: &str = "done";

/// Each place the machine writes to, filled until a write is refused, held
/// full and emptied, as `full` on the daemon's line asks (Q-265): a line
/// each, and one after the last. A pool's steps, said before its own line
/// as each ends, are lines of their own kind ([`Room`]).
///
/// ```text
/// TESTD full pool data at /srv/home 1006632960
/// TESTD full upper<TAB>not full after 300 s, 52428800 bytes in
/// TESTD full done
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Full {
    /// A place filled, and the bytes it took.
    Filled {
        /// The place, as the daemon names it: `upper`, `pool data at
        /// /srv/home`.
        place: String,
        /// The bytes it took.
        bytes: u64,
    },
    /// A place not filled, and why.
    Unfilled {
        /// The place.
        place: String,
        /// Why.
        why: String,
    },
    /// Every place was.
    Done,
}

/// A step of the room watch of a pool the daemon fills (docs/boot/testd.md,
/// `full`; Q-296), in their order ([`Step::ALL`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Step {
    /// Its room watch, started once while the pool is full, failed with
    /// its warning.
    Watched,
    /// The pool emptied and settled -- judged of every pool the daemon
    /// fills, as a pool that did not settle refuses its next write.
    Emptied,
    /// Its room watch, started once more once the pool settled, passed.
    Again,
}

impl Step {
    /// Every step, in the order the daemon takes them.
    pub const ALL: [Self; 3] = [Self::Watched, Self::Emptied, Self::Again];

    /// The word the daemon says it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Watched => "watched",
            Self::Emptied => "emptied",
            Self::Again => "again",
        }
    }

    /// The step `word` says, where it says one.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|step| step.word() == word)
    }
}

impl Full {
    /// The line that says it.
    #[must_use]
    pub fn written(&self) -> String {
        match self {
            Self::Filled { place, bytes } => {
                format!("{PREFIX}{FULL} {} {bytes}", atomos_tsv::escape(place))
            }
            Self::Unfilled { place, why } => format!(
                "{PREFIX}{FULL} {}\t{}",
                atomos_tsv::escape(place),
                atomos_tsv::escape(why)
            ),
            Self::Done => format!("{PREFIX}{FULL} {FILLED}"),
        }
    }

    /// What `line` says of a place filled, where it says it.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let rest = after(line, Speaker::Machine, FULL)?;
        if rest == FILLED {
            return Some(Self::Done);
        }
        if let Some((place, why)) = rest.split_once('\t') {
            return Some(Self::Unfilled {
                place: unescaped(place)?,
                why: unescaped(why)?,
            });
        }
        let (place, bytes) = rest.rsplit_once(' ')?;
        Some(Self::Filled {
            place: unescaped(place)?,
            bytes: decimal(bytes)?,
        })
    }
}

/// The word of the lines that say a step of a filled pool's room watch.
const ROOM: &str = "room";

/// A step of the room watch of a pool `full` on the daemon's line filled
/// (Q-296), said as it ends, before the pool's own line ([`Full`]): the
/// step, the pool, and after a tab why it did not hold, where it did not.
/// A word of its own, `room`, so that no place a pool's line names -- a
/// place may be called anything -- reads as a step.
///
/// ```text
/// TESTD room watched data
/// TESTD room emptied data
/// TESTD room again data<TAB>its room watch failed again
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Room {
    /// The step.
    pub step: Step,
    /// The pool, by its name.
    pub pool: String,
    /// Why the step did not hold; none where it held.
    pub why: Option<String>,
}

impl Room {
    /// The line that says it.
    #[must_use]
    pub fn written(&self) -> String {
        let said = format!(
            "{PREFIX}{ROOM} {} {}",
            self.step.word(),
            atomos_tsv::escape(&self.pool)
        );
        match &self.why {
            Some(why) => format!("{said}\t{}", atomos_tsv::escape(why)),
            None => said,
        }
    }

    /// What `line` says of a step of a pool's room watch, where it says
    /// one.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let rest = after(line, Speaker::Machine, ROOM)?;
        let (said, why) = rest
            .split_once('\t')
            .map_or((rest, None), |(said, why)| (said, Some(why)));
        let (word, pool) = said.split_once(' ')?;
        Some(Self {
            step: Step::of(word)?,
            pool: unescaped(pool)?,
            why: match why {
                Some(why) => Some(unescaped(why)?),
                None => None,
            },
        })
    }
}

/// The word of the lines that say what each part of the machine held.
const MEMORY: &str = "memory";

/// What says a part could not be read, after [`MEMORY`] and a space,
/// before why.
const UNREAD: &str = "failed\t";

/// What says every part was read, after [`MEMORY`] and a space.
const READ: &str = "done";

/// A part of the machine `memory` on the daemon's line reads what it held
/// of (decision 0099): the word after `memory`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Part {
    /// A unit's memory peak.
    Unit,
    /// What a unit holds now.
    Now,
    /// What a unit's group holds that is not available.
    Used,
    /// A counter of OpenZFS's ARC.
    Arc,
    /// A line of the kernel's `/proc/meminfo`, in bytes.
    Meminfo,
    /// A cache of the kernel's slab allocator, in bytes.
    Slab,
    /// The memory the machine was given.
    Machine,
}

impl Part {
    /// Every one there is.
    pub const ALL: [Self; 7] = [
        Self::Unit,
        Self::Now,
        Self::Used,
        Self::Arc,
        Self::Meminfo,
        Self::Slab,
        Self::Machine,
    ];

    /// The word the line says it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Unit => "unit",
            Self::Now => "now",
            Self::Used => "used",
            Self::Arc => "arc",
            Self::Meminfo => "meminfo",
            Self::Slab => "slab",
            Self::Machine => "machine",
        }
    }

    /// The one `word` names, where it names one.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|part| part.word() == word)
    }
}

/// What a part of the machine held, as `memory` on the daemon's line asks:
/// a line for each number, one for each part that could not be read, and
/// one after the last.
///
/// ```text
/// TESTD memory unit unbound.service 20971520
/// TESTD memory failed<TAB>/proc/slabinfo: permission denied
/// TESTD memory done
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Memory {
    /// One number of a part.
    Held {
        /// The part.
        part: Part,
        /// What of it: a unit, a counter, a cache, `given`.
        name: String,
        /// The number, in bytes.
        value: u64,
    },
    /// What could not be read, and why.
    Failed(String),
    /// Every part was read.
    Done,
}

impl Memory {
    /// The line that says it.
    #[must_use]
    pub fn written(&self) -> String {
        match self {
            Self::Held { part, name, value } => format!(
                "{PREFIX}{MEMORY} {} {} {value}",
                part.word(),
                atomos_tsv::escape(name)
            ),
            Self::Failed(why) => format!("{PREFIX}{MEMORY} {UNREAD}{}", atomos_tsv::escape(why)),
            Self::Done => format!("{PREFIX}{MEMORY} {READ}"),
        }
    }

    /// What `line` says a part of the machine held, where it says it.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let rest = after(line, Speaker::Machine, MEMORY)?;
        if rest == READ {
            return Some(Self::Done);
        }
        if let Some(why) = rest.strip_prefix(UNREAD) {
            return unescaped(why).map(Self::Failed);
        }
        let (word, rest) = rest.split_once(' ')?;
        let (name, value) = rest.rsplit_once(' ')?;
        Some(Self::Held {
            part: Part::named(word)?,
            name: unescaped(name)?,
            value: decimal(value)?,
        })
    }
}

/// The word of the line that says how full the connection table is.
const TRACKED: &str = "tracked";

/// How full the kernel's connection table is, as `tracked` on the daemon's
/// line asks (measurement 0097): the connections it holds and the most it
/// may, or why the kernel did not say.
///
/// ```text
/// TESTD tracked 212 167772
/// TESTD tracked failed<TAB>/proc/sys/net/netfilter/nf_conntrack_count: not found
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tracked {
    /// What the table holds.
    Counted(Connections),
    /// Why it was not read.
    Failed(String),
}

impl Tracked {
    /// The line that says it.
    #[must_use]
    pub fn written(&self) -> String {
        match self {
            Self::Counted(connections) => format!("{PREFIX}{TRACKED} {}", connections.written()),
            Self::Failed(why) => format!("{PREFIX}{TRACKED} {UNREAD}{}", atomos_tsv::escape(why)),
        }
    }

    /// What `line` says of the table, where it says it; the kernel's
    /// counters the daemon says after it ([`Tracked::read_counters`]) left
    /// aside.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        Self::read_counters(line).map(|(tracked, _)| tracked)
    }

    /// What `line` says of the table, where it says it, and the kernel's
    /// counters the daemon says after it and a tab: `<name>=<value>` words,
    /// as written -- empty where it says none.
    #[must_use]
    pub fn read_counters(line: &str) -> Option<(Self, &str)> {
        let rest = after(line, Speaker::Machine, TRACKED)?;
        if let Some(failed) = rest.strip_prefix(UNREAD) {
            let (why, counters) = failed.split_once('\t').unwrap_or((failed, ""));
            return unescaped(why).map(|why| (Self::Failed(why), counters));
        }
        let (counts, counters) = rest.split_once('\t').unwrap_or((rest, ""));
        Connections::read(counts).map(|counted| (Self::Counted(counted), counters))
    }
}

/// How full the kernel's connection table is, as `tracked` and the
/// machine's `network tracked` ([`crate::network_state::Network`]) both say
/// it: `<count> <most>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Connections {
    /// The connections it holds: `nf_conntrack_count`.
    pub count: u64,
    /// The most it may: `nf_conntrack_max`.
    pub most: u64,
}

impl Connections {
    /// The two counts, a space between them.
    pub(crate) fn written(self) -> String {
        format!("{} {}", self.count, self.most)
    }

    /// The two counts `text` says, each in digits alone, and nothing else.
    pub(crate) fn read(text: &str) -> Option<Self> {
        let (count, most) = text.split_once(' ')?;
        Some(Self {
            count: decimal(count)?,
            most: decimal(most)?,
        })
    }
}

/// The frame of a line of a service's coverage answer (decision 0277 §9):
/// `TESTD coverage`, the service's unit, and the line of the answer, which
/// [`crate::coverage`] writes and reads.
///
/// ```text
/// TESTD coverage greeter.service + SF:/srv/greeter/server.js
/// TESTD coverage greeter.service recorded 3 47
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coverage {
    /// The service's unit, which holds no white space.
    pub unit: String,
    /// The line of the answer it frames, which holds no line break.
    pub framed: String,
}

impl Coverage {
    /// The line that says it.
    ///
    /// A unit must hold no white space or control character and the framed
    /// line no line break, as none [`crate::coverage`] writes does: one
    /// that does is written all the same and does not read back as itself.
    #[must_use]
    pub fn written(&self) -> String {
        format!(
            "{PREFIX}{} {} {}",
            crate::coverage::WORD,
            self.unit,
            self.framed
        )
    }

    /// The line of a coverage answer `line`, a line the daemon said on its
    /// own line, frames, where it frames one ([`own_line`]).
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let rest = own_line(line)?
            .strip_prefix(crate::coverage::WORD)?
            .strip_prefix(' ')?;
        let (unit, framed) = rest.split_once(' ')?;
        if unit.is_empty()
            || unit
                .chars()
                .any(|character| character.is_whitespace() || character.is_control())
            || framed.contains(['\n', '\r'])
        {
            return None;
        }
        Some(Self {
            unit: unit.to_owned(),
            framed: framed.to_owned(),
        })
    }
}

/// The word of the line that says where an access point stands.
const ACCESS_POINT: &str = "access-point";

/// What follows an access point's network where it was stood up, before a
/// tab and what it broadcasts.
const BROADCASTS: &str = "broadcasts";

/// What follows an access point's network where it could not be stood up,
/// before a tab and why.
const UNSTOOD: &str = "failed";

/// Where an access point the daemon stands for broadcasts
/// (`docs/boot/testd.md`, "The test's own access points"): the name it is
/// broadcast under, the namespace of its simulated radio, and the wire it
/// is bridged to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Broadcast {
    /// The name it is broadcast under.
    pub ssid: String,
    /// The network namespace its radio is in.
    pub namespace: String,
    /// The prober's wire it is bridged to.
    pub wire: String,
}

/// An access point of a WLAN the machine joins, stood up by the daemon's
/// `air` and said on the console: where it broadcasts, or why it could not
/// be stood up.
///
/// ```text
/// TESTD access-point shop broadcasts<TAB>Shop Floor<TAB>air0<TAB>52:54:00:a2:00:00
/// TESTD access-point shop failed<TAB>no radio of the simulator's is free
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessPoint {
    /// The network of the machine's it is the WLAN of.
    pub network: String,
    /// Where it broadcasts, or why it could not be stood up.
    pub stood: Result<Broadcast, String>,
}

impl AccessPoint {
    /// The line that says it.
    #[must_use]
    pub fn written(&self) -> String {
        let network = atomos_tsv::escape(&self.network);
        match &self.stood {
            Ok(Broadcast {
                ssid,
                namespace,
                wire,
            }) => format!(
                "{PREFIX}{ACCESS_POINT} {network} {BROADCASTS}\t{}\t{}\t{}",
                atomos_tsv::escape(ssid),
                atomos_tsv::escape(namespace),
                atomos_tsv::escape(wire)
            ),
            Err(why) => format!(
                "{PREFIX}{ACCESS_POINT} {network} {UNSTOOD}\t{}",
                atomos_tsv::escape(why)
            ),
        }
    }

    /// The access point `line` says, where it says one.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let rest = after(line, Speaker::Machine, ACCESS_POINT)?;
        let (head, fields) = rest.split_once('\t')?;
        let (network, word) = head.rsplit_once(' ')?;
        let stood = match word {
            BROADCASTS => {
                let mut fields = fields.split('\t').map(unescaped);
                let broadcast = Broadcast {
                    ssid: fields.next()??,
                    namespace: fields.next()??,
                    wire: fields.next()??,
                };
                fields.next().is_none().then_some(Ok(broadcast))?
            }
            UNSTOOD => Err(unescaped(fields)?),
            _ => return None,
        };
        Some(Self {
            network: unescaped(network)?,
            stood,
        })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        AccessPoint, Act, Broadcast, Broken, BrokenSummary, Connections, Coverage, Early, Full,
        Marked, Measured, Memory, Network, Nothing, Outcome, Part, Probed, Rebooting, Reply, Room,
        Round, STANDING, Said, Step, Summary, Tracked, Unreadable, machine,
    };
    use crate::answer::{Answer, Speaker, Verdict};

    /// Every line the specification shows that is one of the daemon's
    /// kinds, `docs/boot/testd.md`, each as it is written there -- a tab
    /// where it shows `<TAB>`.
    fn specified() -> Vec<String> {
        include_str!("../../../docs/boot/testd.md")
            .lines()
            .filter(|line| line.starts_with("TESTD "))
            .map(|line| line.replace("<TAB>", "\t"))
            .filter(|line| Said::read(line).is_some())
            .collect()
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: syntax. Oracle: specification.
    /// The document's own examples of every kind, each read and written
    /// back character for character.
    #[test]
    fn every_line_the_specification_shows_reads_and_writes_back_as_written() {
        let shown = specified();
        for line in &shown {
            let said = Said::read(line).expect("a line of the daemon's");
            assert_eq!(&said.written(), line);
        }
        let mut kinds = Vec::new();
        for said in shown.iter().filter_map(|line| Said::read(line)) {
            let kind = std::mem::discriminant(&said);
            if !kinds.contains(&kind) {
                kinds.push(kind);
            }
        }
        // Every kind, the pool's room watch's steps among them, but the
        // answer to `mark`, which the specification names in a table's
        // cell rather than on a line of its own.
        assert_eq!(kinds.len(), 20, "{shown:#?}");
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition, boundary. Oracle: specification.
    /// The two speakers; the counts none, every one, one short, one more and
    /// out of order -- each count once in its order.
    #[test]
    fn a_summary_is_every_count_of_its_speaker_s_in_its_order_and_nothing_else() {
        let machine = Summary::Machine {
            answered: 41,
            failed: 1,
            elsewhere: 45,
            unbuilt: 1,
            unjudged: 0,
        };
        let prober = Summary::Prober {
            answered: 45,
            failed: 1,
        };
        assert_eq!(
            machine.written(),
            "TESTD summary 41 answered, 1 failed, 45 elsewhere, 1 unbuilt, 0 unjudged"
        );
        assert_eq!(
            prober.written(),
            "TESTD probed summary 45 answered, 1 failed"
        );
        assert_eq!(
            Summary::read(&format!(
                "[ 9.3] atomos-testd[664]: {}\r",
                machine.written()
            )),
            Some(machine)
        );
        assert_eq!(Summary::read(&prober.written()), Some(prober));
        // Broken into after its word, a summary is no counts and still the
        // round's last line; the prober's is not the machine's, and a word
        // that only begins with the summary's is none.
        let broken_into = "TESTD summary 41[    3.1] usb 1-1: new device";
        assert_eq!(Summary::read(broken_into), None);
        assert!(Summary::ends(broken_into, Speaker::Machine));
        assert!(!Summary::ends(broken_into, Speaker::Prober));
        assert!(Summary::ends(&prober.written(), Speaker::Prober));
        assert!(!Summary::ends(&prober.written(), Speaker::Machine));
        assert!(!Summary::ends("TESTD summaryx 1", Speaker::Machine));
        assert!(BrokenSummary::ends("TESTD broken summary 2[ 3.1] kernel"));
        assert!(!BrokenSummary::ends("TESTD broken summaryx"));
        assert!(!BrokenSummary::ends("TESTD broken failed a:b [a:1]"));
        assert_eq!(machine.speaker(), Speaker::Machine);
        assert_eq!(prober.speaker(), Speaker::Prober);
        for none in [
            "",
            "TESTD ",
            "TESTD summary",
            "TESTD summary ",
            "TESTD summary 72",
            "TESTD summary 1 answered, 1 failed, 3 elsewhere, 1 unbuilt",
            "TESTD summary 1 answered, 1 failed, 3 elsewhere, 1 unbuilt, 0 unjudged, 0 unjudged",
            "TESTD summary 1 failed, 1 answered, 3 elsewhere, 1 unbuilt, 0 unjudged",
            "TESTD summary 1 answered, x failed, 3 elsewhere, 1 unbuilt, 0 unjudged",
            "TESTD summary 1 answered, 1 failed, 3 elsewhere, 1 unbuilt, 0 unjudged, ",
            "TESTD probed summary 45 answered, 1 failed, 0 elsewhere, 0 unbuilt, 0 unjudged",
            "TESTD summary 45 answered, 1 failed",
            "TESTD summaries 1 answered, 1 failed",
        ] {
            assert_eq!(Summary::read(none), None, "{none:?}");
        }
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition, boundary. Oracle: specification.
    /// The two speakers, and the number missing, doubled and signed.
    #[test]
    fn a_round_is_its_speaker_and_its_number() {
        for (line, speaker) in [
            ("TESTD round 2", Speaker::Machine),
            ("TESTD probed round 2", Speaker::Prober),
        ] {
            let round = Round { speaker, round: 2 };
            assert_eq!(round.written(), line);
            assert_eq!(Round::read(line), Some(round));
        }
        for none in [
            "TESTD round",
            "TESTD round ",
            "TESTD round 2 2",
            "TESTD round -1",
        ] {
            assert_eq!(Round::read(none), None, "{none:?}");
        }
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition. Oracle: specification.
    /// The two speakers, and a why holding a tab and a line break, escaped.
    #[test]
    fn nothing_says_why_on_its_one_line_whatever_why_holds() {
        let nothing = Nothing {
            speaker: Speaker::Machine,
            why: "/usr/lib/atomos/expectations could not be read".to_owned(),
        };
        assert_eq!(
            nothing.written(),
            "TESTD nothing\t/usr/lib/atomos/expectations could not be read"
        );
        let escaped = Nothing {
            speaker: Speaker::Prober,
            why: "private:\tno card\nat all".to_owned(),
        };
        assert_eq!(
            escaped.written(),
            "TESTD probed nothing\tprivate:\\tno card\\nat all"
        );
        assert_eq!(Nothing::read(&escaped.written()), Some(escaped));
        assert_eq!(
            Nothing::read("TESTD nothing\t"),
            Some(Nothing {
                speaker: Speaker::Machine,
                why: String::new()
            })
        );
        for none in [
            "TESTD nothing",
            "TESTD nothing /x could not be read",
            "TESTD nothings\tx",
        ] {
            assert_eq!(Nothing::read(none), None, "{none:?}");
        }
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: boundary. Oracle: specification.
    /// The line's number missing and none, and a why holding a tab.
    #[test]
    fn a_line_that_could_not_be_read_is_its_number_and_why() {
        let unreadable = Unreadable {
            line: 7,
            why: "a field\tmore".to_owned(),
        };
        assert_eq!(
            unreadable.written(),
            "TESTD failed <line 7>\ta field\\tmore"
        );
        assert_eq!(
            Unreadable::read(&unreadable.written()),
            Some(unreadable.clone())
        );
        assert_eq!(Answer::read(&unreadable.written()), None, "no answer");
        for none in [
            "TESTD failed <line >\twhy",
            "TESTD failed <line 7>",
            "TESTD failed <line 7> why",
            "TESTD failed <line x>\twhy",
            "TESTD probed failed <line 7>\twhy",
        ] {
            assert_eq!(Unreadable::read(none), None, "{none:?}");
        }
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition. Oracle: specification.
    /// Begun, failed with a why over two lines, and lines that are neither.
    #[test]
    fn rebooting_is_said_alone_or_with_why_it_failed() {
        assert_eq!(Rebooting::Begun.written(), "TESTD rebooting");
        assert_eq!(Rebooting::read("TESTD rebooting\r"), Some(Rebooting::Begun));
        let failed = Rebooting::Failed("Failed to connect\nto bus".to_owned());
        assert_eq!(
            failed.written(),
            "TESTD rebooting failed\tFailed to connect\\nto bus"
        );
        assert_eq!(Rebooting::read(&failed.written()), Some(failed));
        for none in [
            "TESTD rebooting now",
            "TESTD rebooting failed",
            "TESTD probed rebooting",
        ] {
            assert_eq!(Rebooting::read(none), None, "{none:?}");
        }
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition. Oracle: specification
    /// (docs/boot/testd.md, a test's steps) -- a mark kept, one that was not
    /// with why after a tab, and a unit restarted as a reply of its own.
    #[test]
    fn a_mark_is_kept_or_says_why_not_and_a_restart_is_a_reply() {
        assert_eq!(Marked::new(Ok(())).written(), "TESTD marked");
        let refused = Marked::new(Err("journalctl said\tno".to_owned()));
        assert_eq!(refused.written(), "TESTD marked\tjournalctl said\\tno");
        assert_eq!(Marked::read(&refused.written()), Some(refused));
        assert_eq!(Marked::read("TESTD marked"), Some(Marked { why: None }));
        // On its own line alone (roadmap M0.648): after another writer's
        // words, or with a console's carriage return, it is none.
        for none in [
            "[ 1.0] TESTD marked",
            "TESTD marked\r",
            "TESTD marked later",
            "TESTD markedly",
            "TESTD probed marked",
        ] {
            assert_eq!(Marked::read(none), None, "{none:?}");
        }
        let restarted = Reply::new(Act::Restarted, "a.service", Ok(()));
        assert_eq!(restarted.written(), "TESTD restarted a.service");
        assert_eq!(Reply::read("TESTD restarted a.service"), Some(restarted));
        assert_eq!(
            Reply::read("TESTD restarted a.service\tno such unit"),
            Some(Reply::new(
                Act::Restarted,
                "a.service",
                Err("no such unit".to_owned())
            ))
        );
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition, boundary. Oracle: specification.
    /// Every command's word by its speaker; what follows it: nothing, a why,
    /// a why with a tab, an empty subject.
    #[test]
    fn a_reply_is_its_command_s_word_what_it_was_asked_of_and_why_where_nothing_was_done() {
        assert_eq!(
            Act::ALL.map(Act::word),
            [
                "broke",
                "mended",
                "quorum",
                "air",
                "way",
                "gone",
                "back",
                "at",
                "lease",
                "restarted",
                "ready",
                "reloaded",
                "unruled",
                "unrouted",
                "ruled",
                "upped-first"
            ]
        );
        for act in Act::ALL {
            assert_eq!(Act::named(act.speaker(), act.word()), Some(act));
            let done = Reply::new(act, "a b", Ok(()));
            assert_eq!(Reply::read(&done.written()), Some(done.clone()));
            assert_eq!(done.why, None);
        }
        assert_eq!(Act::named(Speaker::Prober, "broke"), None);
        assert_eq!(Act::named(Speaker::Machine, "gone"), None);
        let broke = Reply::new(Act::Broke, "ssh:reachable/private", Ok(()));
        assert_eq!(broke.written(), "TESTD broke ssh:reachable/private");
        let mended = Reply::new(
            Act::Mended,
            "dns:x",
            Err("it is not broken:\tthe unit\nwould not start".to_owned()),
        );
        assert_eq!(
            mended.written(),
            "TESTD mended dns:x\tit is not broken:\\tthe unit\\nwould not start"
        );
        assert_eq!(
            Reply::read(&format!("[ 3.0] {}\r", mended.written())),
            Some(mended.clone())
        );
        assert_eq!(
            mended.why.as_deref(),
            Some("it is not broken:\tthe unit\nwould not start")
        );
        let at = Reply::new(Act::At, "external 203.0.113.3", Ok(()));
        assert_eq!(at.written(), "TESTD probed at external 203.0.113.3");
        assert_eq!(
            Reply::read("TESTD broke "),
            Some(Reply::new(Act::Broke, "", Ok(())))
        );
        for none in [
            "TESTD broke",
            "TESTD broken failed a:b [a:1]\twhy\ttook=1",
            "TESTD probed broke a:b",
            "TESTD gone dns",
            "TESTD break a:b",
        ] {
            assert_eq!(Reply::read(none), None, "{none:?}");
        }
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition, boundary. Oracle: specification.
    /// The seven outcomes; why empty and over lines with tabs, `took`
    /// missing, doubled and no number, `at` said and not, doubled and no
    /// number, an id with a space, an origin unclosed.
    #[test]
    fn a_broken_claim_is_its_outcome_the_claim_why_and_how_long_it_took() {
        assert_eq!(
            Outcome::ALL.map(Outcome::word),
            [
                "failed", "held", "unproven", "unmended", "none", "unheld", "unjudged"
            ]
        );
        for outcome in Outcome::ALL {
            assert_eq!(Outcome::named(outcome.word()), Some(outcome));
            let broken = Broken {
                outcome,
                id: "a:b".to_owned(),
                origin: "a:1".to_owned(),
                why: String::new(),
                took: 0,
                taken: None,
                at: None,
            };
            assert_eq!(
                broken.written(),
                format!("TESTD broken {} a:b [a:1]\t\ttook=0", outcome.word())
            );
            assert_eq!(Broken::read(&broken.written()), Some(broken.clone()));
            let judged = Broken {
                at: Some(1_798_134_594_123),
                ..broken
            };
            assert_eq!(
                judged.written(),
                format!(
                    "TESTD broken {} a:b [a:1]\t\ttook=0\tat=1798134594123",
                    outcome.word()
                )
            );
            assert_eq!(Broken::read(&judged.written()), Some(judged));
        }
        let held = Broken {
            outcome: Outcome::Held,
            id: "tests:web-runs".to_owned(),
            origin: "tests.name:14".to_owned(),
            why: "it held\tbroken;\nthe manager said: x\\y".to_owned(),
            took: 5310,
            taken: None,
            at: None,
        };
        assert_eq!(
            held.written(),
            "TESTD broken held tests:web-runs [tests.name:14]\tit held\\tbroken;\\nthe manager \
             said: x\\\\y\ttook=5310"
        );
        assert_eq!(
            Broken::read(&format!("[ 9.1] {}\r", held.written())),
            Some(held)
        );
        for none in [
            "TESTD broken failed a:b [a:1]",
            "TESTD broken failed a:b [a:1]\twhy",
            "TESTD broken failed a:b [a:1]\twhy\ttook=",
            "TESTD broken failed a:b [a:1]\twhy\ttook=1\ttook=2",
            "TESTD broken failed a:b [a:1]\twhy\ttook=1\tat=",
            "TESTD broken failed a:b [a:1]\twhy\ttook=1\tat=soon",
            "TESTD broken failed a:b [a:1]\twhy\ttook=1\tat=2\tat=3",
            "TESTD broken failed a:b [a:1]\twhy\tat=2",
            "TESTD broken failed a:b [a:1]\twhy\ttook=soon",
            "TESTD broken failed a b [a:1]\twhy\ttook=1",
            "TESTD broken failed a:b [a:1\twhy\ttook=1",
            "TESTD broken failed  [a:1]\twhy\ttook=1",
            "TESTD broken passed a:b [a:1]\twhy\ttook=1",
            "TESTD broken failed a:b [a:\u{1b}1]\twhy\ttook=1",
            "TESTD broken summary 1 failed as they should, 0 did not, 0 without a breaker",
        ] {
            assert_eq!(Broken::read(none), None, "{none:?}");
        }
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: boundary. Oracle: specification.
    /// A count missing, and one under another word.
    #[test]
    fn the_breaking_run_s_summary_is_its_three_counts() {
        let summary = BrokenSummary {
            failed: 61,
            wrong: 2,
            none: 30,
        };
        let line = "TESTD broken summary 61 failed as they should, 2 did not, 30 without a breaker";
        assert_eq!(summary.written(), line);
        assert_eq!(BrokenSummary::read(line), Some(summary));
        for none in [
            "TESTD broken summary",
            "TESTD broken summary 61 failed as they should, 2 did not",
            "TESTD broken summary 61 failed, 2 did not, 30 without a breaker",
        ] {
            assert_eq!(BrokenSummary::read(none), None, "{none:?}");
        }
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition, boundary. Oracle: specification.
    /// Filled, not filled and done; a place named `done`, a place with a
    /// tab, an empty place, no bytes.
    #[test]
    fn a_place_is_said_filled_with_its_bytes_or_with_why_and_the_last_line_says_done() {
        let filled = Full::Filled {
            place: "pool data at /srv/home".to_owned(),
            bytes: 1_006_632_960,
        };
        assert_eq!(
            filled.written(),
            "TESTD full pool data at /srv/home 1006632960"
        );
        let unfilled = Full::Unfilled {
            place: "upper".to_owned(),
            why: "not full after 300 s,\t52428800 bytes in".to_owned(),
        };
        assert_eq!(
            unfilled.written(),
            "TESTD full upper\tnot full after 300 s,\\t52428800 bytes in"
        );
        assert_eq!(Full::Done.written(), "TESTD full done");
        for full in [
            filled,
            unfilled,
            Full::Done,
            Full::Filled {
                place: "done".to_owned(),
                bytes: 1,
            },
            Full::Unfilled {
                place: "done".to_owned(),
                why: String::new(),
            },
            Full::Filled {
                place: "a\tb".to_owned(),
                bytes: 2,
            },
            Full::Filled {
                place: String::new(),
                bytes: 3,
            },
        ] {
            assert_eq!(Full::read(&full.written()), Some(full));
        }
        for none in [
            "TESTD full",
            "TESTD full upper",
            "TESTD full upper x",
            "TESTD fuller done",
        ] {
            assert_eq!(Full::read(none), None, "{none:?}");
        }
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition, boundary. Oracle: specification.
    /// Every part, one that could not be read, and the last line; a name
    /// with a space, no value, a part of no such word.
    #[test]
    fn each_part_s_number_is_said_by_its_word_and_the_last_line_says_done() {
        assert_eq!(
            Part::ALL.map(Part::word),
            ["unit", "now", "used", "arc", "meminfo", "slab", "machine"]
        );
        for part in Part::ALL {
            assert_eq!(Part::named(part.word()), Some(part));
            let held = Memory::Held {
                part,
                name: "a b".to_owned(),
                value: 4096,
            };
            assert_eq!(Memory::read(&held.written()), Some(held));
        }
        let unit = Memory::Held {
            part: Part::Unit,
            name: "unbound.service".to_owned(),
            value: 20_971_520,
        };
        assert_eq!(unit.written(), "TESTD memory unit unbound.service 20971520");
        let failed = Memory::Failed("/proc/slabinfo:\tdenied".to_owned());
        assert_eq!(
            failed.written(),
            "TESTD memory failed\t/proc/slabinfo:\\tdenied"
        );
        assert_eq!(Memory::read(&failed.written()), Some(failed));
        assert_eq!(Memory::Done.written(), "TESTD memory done");
        assert_eq!(Memory::read("TESTD memory done\r"), Some(Memory::Done));
        for none in [
            "TESTD memory",
            "TESTD memory unit unbound.service",
            "TESTD memory unit unbound.service x",
            "TESTD memory heap a 1",
            "TESTD memory failed",
        ] {
            assert_eq!(Memory::read(none), None, "{none:?}");
        }
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition, boundary. Oracle: specification.
    /// Counted, and failed with a tab in why; a count missing, one more.
    #[test]
    fn the_table_is_said_as_how_full_and_how_large_or_why_not() {
        let counted = Tracked::Counted(Connections {
            count: 212,
            most: 167_772,
        });
        assert_eq!(counted.written(), "TESTD tracked 212 167772");
        assert_eq!(Tracked::read(&counted.written()), Some(counted));
        let failed = Tracked::Failed("nf_conntrack_count:\tnot found".to_owned());
        assert_eq!(
            failed.written(),
            "TESTD tracked failed\tnf_conntrack_count:\\tnot found"
        );
        assert_eq!(Tracked::read(&failed.written()), Some(failed));
        for none in [
            "TESTD tracked",
            "TESTD tracked 212",
            "TESTD tracked 212 1 2",
            "TESTD tracked failed",
        ] {
            assert_eq!(Tracked::read(none), None, "{none:?}");
        }
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition, boundary. Oracle: specification.
    /// A frame's unit and line; no line, a unit with a tab, a line with a
    /// line break.
    #[test]
    fn a_coverage_line_is_framed_by_its_unit() {
        let framed = Coverage {
            unit: "stubborn.service".to_owned(),
            framed: "unrecorded\tthe service does not exit".to_owned(),
        };
        assert_eq!(
            framed.written(),
            "TESTD coverage stubborn.service unrecorded\tthe service does not exit"
        );
        assert_eq!(Coverage::read(&framed.written()), Some(framed.clone()));
        for none in [
            format!("[ 9.1] atomos-testd[1]: {}", framed.written()).as_str(),
            format!("{}\r", framed.written()).as_str(),
            "TESTD coverage",
            "TESTD coverage a.service",
            "TESTD coverage  + x",
            "TESTD coverage a\tb + x",
            "TESTD coverage a.service + x\ny",
            "TESTD coverage a.service + x\ry",
        ] {
            assert_eq!(Coverage::read(none), None, "{none:?}");
        }
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition, boundary. Oracle: specification.
    /// Stood up and not; a field missing, one more, a word of neither, a
    /// name and a why holding a tab and a line break.
    #[test]
    fn an_access_point_is_where_it_broadcasts_or_why_it_could_not_be_stood_up() {
        let stood = AccessPoint {
            network: "shop".to_owned(),
            stood: Ok(Broadcast {
                ssid: "Shop Floor".to_owned(),
                namespace: "air0".to_owned(),
                wire: "52:54:00:a2:00:00".to_owned(),
            }),
        };
        assert_eq!(
            stood.written(),
            "TESTD access-point shop broadcasts\tShop Floor\tair0\t52:54:00:a2:00:00"
        );
        assert_eq!(AccessPoint::read(&stood.written()), Some(stood));
        let odd = AccessPoint {
            network: "a b".to_owned(),
            stood: Ok(Broadcast {
                ssid: "tab\there\nand there".to_owned(),
                namespace: String::new(),
                wire: "w".to_owned(),
            }),
        };
        assert_eq!(AccessPoint::read(&odd.written()), Some(odd));
        let unstood = AccessPoint {
            network: "shop".to_owned(),
            stood: Err("no radio\tis free".to_owned()),
        };
        assert_eq!(
            unstood.written(),
            "TESTD access-point shop failed\tno radio\\tis free"
        );
        assert_eq!(AccessPoint::read(&unstood.written()), Some(unstood));
        for none in [
            "TESTD access-point",
            "TESTD access-point shop broadcasts",
            "TESTD access-point shop broadcasts\tShop\tair0",
            "TESTD access-point shop broadcasts\tShop\tair0\tw\tmore",
            "TESTD access-point shop stood\tShop\tair0\tw",
            "TESTD access-point broadcasts\tShop\tair0\tw",
        ] {
            assert_eq!(AccessPoint::read(none), None, "{none:?}");
        }
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition. Oracle: specification.
    /// Lines of no kind: empty, the prefix alone, another program's line, a
    /// word of no kind, the prober's word where only the machine's daemon
    /// says it.
    #[test]
    fn what_is_no_line_of_the_daemon_s_is_read_as_none() {
        for none in [
            "",
            "TESTD",
            "TESTD ",
            "TESTD probed ",
            "Welcome to gw!",
            "TESTD weather sunny",
            "TESTD probed full done",
            "TESTD probed tracked 1 2",
            "TESTD probing: on every wire",
            "TESTD probed probing: on every wire, waiting for the machine",
            "TESTD early-tasks journal=1",
            "TESTD probed measured units 1",
            "TESTD probed early-tasks unread\tno bus",
        ] {
            assert_eq!(Said::read(none), None, "{none:?}");
        }
        // A reading that does not read is the readings' own to refuse
        // (`crate::measured::Garbled`), and is no line of any kind.
        let garbled = "TESTD measured units x";
        assert!(matches!(
            crate::measured::Measured::read(garbled),
            Some(Err(_))
        ));
        assert_eq!(Said::read(garbled), None);
        assert_eq!(
            Said::read(&format!("[ 3.1] TESTD {STANDING}\r")),
            Some(Said::Standing)
        );
        assert_eq!(
            Said::Standing.written(),
            "TESTD probing: on every wire, waiting for the machine"
        );
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition (a place named as a step
    /// of a pool's room watch; a step). Oracle: specification
    /// (docs/boot/testd.md, `full`).
    #[test]
    fn a_place_named_as_a_step_is_a_place_and_a_step_says_room() {
        assert_eq!(
            Said::read("TESTD full watched data\tnot full after 300 s"),
            Some(Said::Full(Full::Unfilled {
                place: "watched data".to_owned(),
                why: "not full after 300 s".to_owned(),
            }))
        );
        assert_eq!(
            Said::read("[ 9.4] atomos-testd[1]: TESTD room again data\tit failed again\r"),
            Some(Said::Room(Room {
                step: Step::Again,
                pool: "data".to_owned(),
                why: Some("it failed again".to_owned()),
            }))
        );
        assert_eq!(Room::read("TESTD room settled data"), None);
        assert_eq!(Room::read("TESTD room watched"), None);
    }

    /// Any text, as a why, a place or a name holds it: control characters
    /// and backslashes among it.
    fn text() -> impl Strategy<Value = String> {
        "(?s).{0,24}"
    }

    fn a_summary() -> impl Strategy<Value = Summary> {
        prop_oneof![
            any::<[usize; 5]>().prop_map(|[answered, failed, elsewhere, unbuilt, unjudged]| {
                Summary::Machine {
                    answered,
                    failed,
                    elsewhere,
                    unbuilt,
                    unjudged,
                }
            }),
            any::<[usize; 2]>().prop_map(|[answered, failed]| Summary::Prober { answered, failed }),
        ]
    }

    fn a_speaker() -> impl Strategy<Value = Speaker> {
        prop_oneof![Just(Speaker::Machine), Just(Speaker::Prober)]
    }

    fn a_broken() -> impl Strategy<Value = Broken> {
        (
            proptest::sample::select(Outcome::ALL.to_vec()),
            // An id and an origin as a claims file holds them.
            "[a-z]{1,8}:[^ \\p{Cc}]{0,16}",
            "[^\\p{Cc}]{0,24}",
            text(),
            any::<u64>(),
            proptest::option::of((any::<u64>(), any::<u64>())),
            proptest::option::of(any::<u64>()),
        )
            .prop_map(|(outcome, id, origin, why, took, taken, at)| Broken {
                outcome,
                id,
                origin,
                why,
                took,
                taken: taken
                    .map(|(steal, unaccounted)| crate::answer::Taken { steal, unaccounted }),
                at,
            })
    }

    fn a_full() -> impl Strategy<Value = Full> {
        prop_oneof![
            (text(), any::<u64>()).prop_map(|(place, bytes)| Full::Filled { place, bytes }),
            (text(), text()).prop_map(|(place, why)| Full::Unfilled { place, why }),
            Just(Full::Done),
        ]
    }

    fn a_room() -> impl Strategy<Value = Room> {
        (
            proptest::sample::select(Step::ALL.to_vec()),
            text(),
            proptest::option::of(text()),
        )
            .prop_map(|(step, pool, why)| Room { step, pool, why })
    }

    /// The kinds whose own reader reads `line`, each by its name: each
    /// reader asked alone, not in [`Said::read`]'s order.
    fn kinds_reading(line: &str) -> Vec<&'static str> {
        [
            ("answer", Answer::read(line).is_some()),
            ("summary", Summary::read(line).is_some()),
            ("round", Round::read(line).is_some()),
            ("nothing", Nothing::read(line).is_some()),
            ("unreadable", Unreadable::read(line).is_some()),
            ("rebooting", Rebooting::read(line).is_some()),
            ("reply", Reply::read(line).is_some()),
            ("broken", Broken::read(line).is_some()),
            ("broken summary", BrokenSummary::read(line).is_some()),
            ("full", Full::read(line).is_some()),
            ("room", Room::read(line).is_some()),
            ("memory", Memory::read(line).is_some()),
            ("tracked", Tracked::read(line).is_some()),
            ("coverage", Coverage::read(line).is_some()),
            ("standing", machine(line) == Some(STANDING)),
            ("access point", AccessPoint::read(line).is_some()),
            ("measured", matches!(Measured::read(line), Some(Ok(_)))),
            ("network", Network::read(line).is_some()),
            ("probed", Probed::read(line).is_some()),
            ("early", Early::read(line).is_some()),
            ("marked", Marked::read(line).is_some()),
        ]
        .into_iter()
        .filter_map(|(kind, reads)| reads.then_some(kind))
        .collect()
    }

    fn a_memory() -> impl Strategy<Value = Memory> {
        prop_oneof![
            (
                proptest::sample::select(Part::ALL.to_vec()),
                text(),
                any::<u64>()
            )
                .prop_map(|(part, name, value)| Memory::Held { part, name, value }),
            text().prop_map(Memory::Failed),
            Just(Memory::Done),
        ]
    }

    fn an_answer() -> impl Strategy<Value = Answer> {
        (
            a_speaker(),
            proptest::sample::select(Verdict::ALL.to_vec()),
            "[a-z]{1,8}:[^ \\p{Cc}]{0,16}",
            "[^\\]\\p{Cc}]{0,24}",
            text(),
        )
            .prop_map(|(speaker, verdict, id, origin, reason)| Answer {
                reason,
                ..Answer::new(speaker, verdict, &id, &origin)
            })
    }

    /// Every kind of line, any of each.
    fn said() -> impl Strategy<Value = Said> {
        prop_oneof![
            an_answer().prop_map(Said::Answer),
            a_summary().prop_map(Said::Summary),
            (a_speaker(), any::<u64>())
                .prop_map(|(speaker, round)| Said::Round(Round { speaker, round })),
            (a_speaker(), text())
                .prop_map(|(speaker, why)| Said::Nothing(Nothing { speaker, why })),
            (any::<usize>(), text())
                .prop_map(|(line, why)| Said::Unreadable(Unreadable { line, why })),
            prop_oneof![Just(Rebooting::Begun), text().prop_map(Rebooting::Failed)]
                .prop_map(Said::Rebooting),
            (
                proptest::sample::select(Act::ALL.to_vec()),
                text(),
                proptest::option::of(text())
            )
                .prop_map(|(act, subject, why)| Said::Reply(Reply {
                    act,
                    subject,
                    why
                })),
            a_broken().prop_map(Said::Broken),
            any::<[usize; 3]>().prop_map(|[failed, wrong, none]| Said::BrokenSummary(
                BrokenSummary {
                    failed,
                    wrong,
                    none
                }
            )),
            a_full().prop_map(Said::Full),
            a_room().prop_map(Said::Room),
            a_memory().prop_map(Said::Memory),
            prop_oneof![
                any::<(u64, u64)>()
                    .prop_map(|(count, most)| Tracked::Counted(Connections { count, most })),
                text().prop_map(Tracked::Failed),
            ]
            .prop_map(Said::Tracked),
            ("[a-z.@-]{1,16}", "[^\n\r]{0,32}")
                .prop_map(|(unit, framed)| Said::Coverage(Coverage { unit, framed })),
            Just(Said::Standing),
            (
                text(),
                prop_oneof![
                    (text(), text(), text()).prop_map(|(ssid, namespace, wire)| Ok(Broadcast {
                        ssid,
                        namespace,
                        wire
                    })),
                    text().prop_map(Err),
                ]
            )
                .prop_map(|(network, stood)| Said::AccessPoint(AccessPoint { network, stood })),
            crate::measured::tests::a_reading().prop_map(Said::Measured),
            crate::network_state::tests::a_network().prop_map(Said::Network),
            crate::network_state::tests::a_probed().prop_map(Said::Probed),
            crate::early::tests::an_early().prop_map(Said::Early),
            proptest::option::of(text()).prop_map(|why| Said::Marked(Marked { why })),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: C-TECHNOLOGIES-1. Technique: property. Oracle: relation.
        /// A line is one line, and reads back as what it was written from
        /// -- and as no other kind.
        #[test]
        fn every_line_of_every_kind_is_one_line_that_reads_back_as_itself(said in said()) {
            let line = said.written();
            prop_assert!(!line.contains('\n'), "{line:?}");
            prop_assert_eq!(Said::read(&line), Some(said));
        }

        /// Verifies: C-TECHNOLOGIES-1. Technique: property. Oracle: relation
        /// (the coordinator's ruling of 2026-12-30: no two kinds read the
        /// same line, by the form). A line of any kind is read by its own
        /// kind's reader and by no other's, each asked alone -- a place
        /// called as a step of a pool's room watch is a place.
        #[test]
        fn no_line_of_one_kind_is_read_by_another_kind_s_reader(said in said()) {
            let line = said.written();
            prop_assert_eq!(kinds_reading(&line).len(), 1, "{:?}: {:?}", line, kinds_reading(&line));
        }

        /// Verifies: C-TECHNOLOGIES-1. Technique: property. Oracle: relation.
        /// Any text is read or refused, and what is read is written as a
        /// line that reads the same.
        #[test]
        fn any_text_is_read_or_refused_and_what_is_read_writes_back_the_same(
            line in "TESTD (probed )?[a-z]{0,9}[ \t]\\PC{0,24}\t?\\PC{0,12}",
        ) {
            if let Some(said) = Said::read(&line) {
                prop_assert_eq!(Said::read(&said.written()), Some(said));
            }
        }
    }
}
