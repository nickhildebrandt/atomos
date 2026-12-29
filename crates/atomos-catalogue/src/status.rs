// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a machine's status is said in ([decision
//! 0302](../../../docs/decisions/0302-what-a-machine-says-of-itself.md)):
//! the five [`Verdict`]s a runtime check gives and `atomos status` shows,
//! and the [`Category`]s its items are grouped in: the fifteen of a machine,
//! and `build`, which only the administrator's computer answers.
//!
//! Both live in this leaf, beneath the status model (`atomos-status`) and the
//! runtime checks of this catalogue alike, so that a check's "what to do"
//! for a verdict, the model's judgement and the word the Resource Monitor
//! says of a device are one type, never three. `status::Category` is the status's grouping
//! (decision 0302's word, `atomos status <category>`); the crate's root
//! [`Category`](crate::Category) is what a finding is about (decision
//! 0154): the module's path keeps the two apart.
//!
//! How each verdict is said and shown is one table, [`Verdict::presentation`]: its
//! word, its heading, its count, its [`Colour`] and its mark, which every surface that
//! shows a verdict -- `atomos status`, the generated Grafana dashboards,
//! Settings, the seat's notifications, the plane's messages -- reads, and
//! none writes as a literal of its own (CONTRIBUTING §6b, "One scale of how
//! something stands"). One column is still missing: the priority a finding
//! of each verdict is said at in the journal. The priority's type,
//! `atomos_journal::Priority`, is in a crate that links `atomos-syscall`,
//! which this leaf beneath `atomos-output` may not reach (decision 0200),
//! and no crate re-exports another workspace crate's item (§5d rule 11);
//! the column comes with the block that moves the type into `atomos-error`
//! (roadmap M7.106; the coordinator, 2026-12-28).

use std::fmt;
use std::str::FromStr;

use atomos_gettext::Message;

/// The context of every message of the scale's table: "warning" the
/// verdict, never "warning" a build's finding (decision 0154), to a
/// translator.
const CONTEXT: &str = "verdict";

/// How a subject stands, judged: one scale for `atomos status`, the fleet's
/// Grafana and the Management Plane's mail, numbered as the metric
/// `atomos_check_state` says it (the research of the dashboards, §3.3:
/// 0 to 4, unknown 3 and the worst step 4), so that the worst of
/// several is their `max()`. `Unknown` ranks above `Warning`: what cannot be
/// confirmed fine is never shown so. Its words are the coordinator's ruling
/// C9-b of 2026-12-27 (decision 0302, amended): the research's state 4,
/// "critical", is [`Verdict::Fault`], so that "critical" is a step of the
/// [`Severity`](crate::Severity) alone and no word belongs to two scales.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verdict {
    /// As wanted: within every expectation.
    Fine,
    /// Worth knowing, no risk now: an update staged for the next start, a
    /// recommendation.
    Notice,
    /// A risk or a degradation, to be acted on within days: redundancy lost,
    /// a backup late, a certificate expiring.
    Warning,
    /// Not assessable: the source could not be read, or what was read is
    /// older than its bound.
    Unknown,
    /// What should hold does not: a service lost, data at risk, integrity
    /// broken; to be acted on now.
    Fault,
}

impl Verdict {
    /// Every verdict, in the order of its state, fine first.
    pub const ALL: [Self; 5] = [
        Self::Fine,
        Self::Notice,
        Self::Warning,
        Self::Unknown,
        Self::Fault,
    ];

    /// How it is said and shown: the scale's one table, a row a step.
    #[must_use]
    pub const fn presentation(self) -> Presentation {
        match self {
            Self::Fine => Presentation {
                word: Message::in_context(CONTEXT, "fine"),
                heading: Message::in_context(CONTEXT, "Normal operation"),
                counted: Message {
                    context: Some(CONTEXT),
                    identifier: "%d fine",
                    plural: Some("%d fine"),
                },
                colour: Colour::Green,
                mark: ' ',
            },
            Self::Notice => Presentation {
                word: Message::in_context(CONTEXT, "notice"),
                heading: Message::in_context(CONTEXT, "Recommendations"),
                counted: Message {
                    context: Some(CONTEXT),
                    identifier: "%d notice",
                    plural: Some("%d notices"),
                },
                colour: Colour::Blue,
                mark: 'i',
            },
            Self::Warning => Presentation {
                word: Message::in_context(CONTEXT, "warning"),
                heading: Message::in_context(CONTEXT, "Attention required"),
                counted: Message {
                    context: Some(CONTEXT),
                    identifier: "%d warning",
                    plural: Some("%d warnings"),
                },
                colour: Colour::Amber,
                mark: '!',
            },
            Self::Unknown => Presentation {
                word: Message::in_context(CONTEXT, "unknown"),
                heading: Message::in_context(CONTEXT, "Not assessable"),
                counted: Message {
                    context: Some(CONTEXT),
                    identifier: "%d unknown",
                    plural: Some("%d unknown"),
                },
                colour: Colour::Grey,
                mark: '?',
            },
            Self::Fault => Presentation {
                word: Message::in_context(CONTEXT, "fault"),
                heading: Message::in_context(CONTEXT, "Fault: act now"),
                counted: Message {
                    context: Some(CONTEXT),
                    identifier: "%d fault",
                    plural: Some("%d faults"),
                },
                colour: Colour::Red,
                mark: 'x',
            },
        }
    }

    /// What it means, in one sentence: the definition the command-line
    /// standard's table of words says beside the outcomes of checks
    /// (docs/cli/standard.md, "Outcomes"), a scale of its own.
    #[must_use]
    pub const fn meaning(self) -> &'static str {
        match self {
            Self::Fine => "As wanted: within every expectation.",
            Self::Notice => {
                "Worth knowing, no risk now: an update staged for the next start, a \
                 recommendation."
            }
            Self::Warning => {
                "A risk or a degradation, to be acted on within days: redundancy lost, a backup \
                 late, a certificate expiring."
            }
            Self::Unknown => {
                "Not assessable: the source could not be read, or what was read is older than its \
                 bound."
            }
            Self::Fault => {
                "What should hold does not: a service lost, data at risk, integrity broken; to be \
                 acted on now."
            }
        }
    }

    /// The word the command line, the JSON and `lshardware` say it with:
    /// its table's word, in English, which is its message's identifier.
    #[must_use]
    pub const fn word(self) -> &'static str {
        self.presentation().word.identifier
    }

    /// `count` of it, in English, as the command line counts it: "1 fault",
    /// "2 warnings" -- its table's count, its plural chosen by `count`.
    #[must_use]
    pub fn counted(self, count: usize) -> String {
        let form = self
            .presentation()
            .counted
            .english(Some(u64::try_from(count).unwrap_or(u64::MAX)));
        atomos_gettext::filled(form, &[count.to_string()])
    }

    /// Its value of the metric `atomos_check_state`, 0 to 4.
    #[must_use]
    pub fn state(self) -> u8 {
        match self {
            Self::Fine => 0,
            Self::Notice => 1,
            Self::Warning => 2,
            Self::Unknown => 3,
            Self::Fault => 4,
        }
    }

    /// Whether it is a problem a person is shown first: a warning, an
    /// unknown or a fault -- never a notice, which asks nothing of anyone.
    #[must_use]
    pub fn is_problem(self) -> bool {
        matches!(self, Self::Warning | Self::Unknown | Self::Fault)
    }
}

/// How one verdict is said and shown: a row of the scale's one table
/// ([`Verdict::presentation`]). Each text is a message of the catalogue's
/// (`msgctxt` "verdict"), said in English where atomos speaks English -- the
/// command line, services, the journal, the plane's messages
/// (D-20261227-1936-3) -- and translated where the desktop, Settings and
/// the seat, speaks the person's language (decision 0302).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Presentation {
    /// Its word: the step's name, wherever a verdict is said -- on every
    /// panel and in every row, a line, a cell or a label.
    pub word: Message,
    /// Its heading, a page's headline alone -- a finding's page, Settings'
    /// top line, the home page -- never a panel or a row (the coordinator,
    /// 2026-12-27 21:05): the plan's words for the step (the research of
    /// the dashboards, §3.3, adopted under Q-476), so that a person sees at
    /// once whether all is well, there are only hints, or something is to
    /// be done.
    pub heading: Message,
    /// How many of a whole are of it: `%d` their count, the plural chosen
    /// by it.
    pub counted: Message,
    /// Its colour, never the only carrier: its word or heading is always
    /// beside it.
    pub colour: Colour,
    /// Its mark: the one ASCII character a line of text begins with, so
    /// that a verdict is read where no colour is shown -- a space for fine,
    /// which asks nothing.
    pub mark: char,
}

/// The colour a verdict is shown in: one name a step, after the research of
/// the dashboards (§3.3), which each surface draws in its own palette --
/// Grafana's named colours, the terminal's, the desktop's. Colour never
/// carries a verdict alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Colour {
    /// [`Verdict::Fine`]'s.
    Green,
    /// [`Verdict::Notice`]'s.
    Blue,
    /// [`Verdict::Warning`]'s.
    Amber,
    /// [`Verdict::Unknown`]'s: never green, since what cannot be confirmed
    /// fine is never shown so.
    Grey,
    /// [`Verdict::Fault`]'s.
    Red,
}

/// A group of a machine's status, in the order the first page of
/// `atomos status` says them (decision 0302): each item belongs to one, the
/// first segment of its dotted identifier. The first fifteen are a
/// machine's; [`Category::Build`] is the administrator's computer's alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Category {
    /// The machine's name, role and place.
    Machine,
    /// The image it runs: version, signature, slots, kernel.
    Image,
    /// The newest version it was given, and when it takes it.
    Update,
    /// The project's claims, wanted against is.
    Project,
    /// Failed units, crashes, pressure, power.
    Health,
    /// What it offers and what it draws on.
    Services,
    /// Its networks and its way out.
    Network,
    /// Its clock and the servers it follows.
    Time,
    /// Secure Boot, the vault, certificates and keys.
    Security,
    /// The pools and their boot side.
    Storage,
    /// Its backups' last good copies.
    Backup,
    /// Desktop apps, workloads and databases.
    Applications,
    /// Who is logged in.
    People,
    /// The hardware, in one line pointing to the Resource Monitor, which
    /// shows each part (D-20261228-0305-7).
    Hardware,
    /// What it said that matters.
    Messages,
    /// Whether the administrator's computer can build: its virtualisation,
    /// its sandbox, its cache and its room (the doctor's checks of the
    /// build host, decision 0302).
    Build,
}

impl Category {
    /// Every category, in the first page's order.
    pub const ALL: [Self; 16] = [
        Self::Machine,
        Self::Image,
        Self::Update,
        Self::Project,
        Self::Health,
        Self::Services,
        Self::Network,
        Self::Time,
        Self::Security,
        Self::Storage,
        Self::Backup,
        Self::Applications,
        Self::People,
        Self::Hardware,
        Self::Messages,
        Self::Build,
    ];

    /// The word of the command line, the JSON and an item's identifier.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Machine => "machine",
            Self::Image => "image",
            Self::Update => "update",
            Self::Project => "project",
            Self::Health => "health",
            Self::Services => "services",
            Self::Network => "network",
            Self::Time => "time",
            Self::Security => "security",
            Self::Storage => "storage",
            Self::Backup => "backup",
            Self::Applications => "applications",
            Self::People => "people",
            Self::Hardware => "hardware",
            Self::Messages => "messages",
            Self::Build => "build",
        }
    }
}

/// A word that names no category.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unlisted {
    /// The word, as it was given.
    pub word: String,
}

impl fmt::Display for Unlisted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{:?} is no category of a machine's status",
            self.word
        )
    }
}

impl FromStr for Category {
    type Err = Unlisted;

    /// The category a word names, exactly as [`Category::word`] writes it.
    fn from_str(word: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|category| category.word() == word)
            .ok_or_else(|| Unlisted {
                word: word.to_owned(),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::{Category, Colour, Unlisted, Verdict};

    /// Verifies: REQ-STATUS-22. Technique: exhaustive. Oracle: specification
    /// (the coordinator's ruling C9-b of 2026-12-27; the research of the
    /// dashboards, §3.3, its headings and colours).
    ///
    /// The scale's one table, row for row: each step's word, heading and
    /// colour, every message in the context "verdict"; the word the command
    /// line says is the word's message; and no two steps share a word, a
    /// heading or a colour.
    #[test]
    fn each_verdict_is_said_by_its_row_of_the_one_table() {
        assert_eq!(
            Verdict::ALL.map(|verdict| {
                let row = verdict.presentation();
                (
                    row.word.identifier,
                    row.heading.identifier,
                    row.colour,
                    row.mark,
                )
            }),
            [
                ("fine", "Normal operation", Colour::Green, ' '),
                ("notice", "Recommendations", Colour::Blue, 'i'),
                ("warning", "Attention required", Colour::Amber, '!'),
                ("unknown", "Not assessable", Colour::Grey, '?'),
                ("fault", "Fault: act now", Colour::Red, 'x')
            ]
        );
        for verdict in Verdict::ALL {
            let row = verdict.presentation();
            assert_eq!(verdict.word(), row.word.identifier);
            for message in [row.word, row.heading, row.counted] {
                assert_eq!(message.context, Some("verdict"));
            }
            assert_eq!(row.word.plural, None);
            assert_eq!(row.heading.plural, None);
            assert!(row.mark.is_ascii());
            for other in Verdict::ALL.into_iter().filter(|other| *other != verdict) {
                let theirs = other.presentation();
                assert_ne!(theirs.word, row.word);
                assert_ne!(theirs.heading, row.heading);
                assert_ne!(theirs.colour, row.colour);
                assert_ne!(theirs.mark, row.mark);
            }
        }
    }

    /// Verifies: REQ-STATUS-22. Technique: exhaustive, boundary. Oracle:
    /// specification (English's two forms, `ngettext`'s choice).
    ///
    /// A count of each step in English: the singular for one alone, its
    /// count written in its place.
    #[test]
    fn a_verdict_is_counted_in_its_table_s_words() {
        assert_eq!(
            Verdict::ALL.map(|verdict| [0, 1, 2].map(|count| verdict.counted(count))),
            [
                ["0 fine", "1 fine", "2 fine"],
                ["0 notices", "1 notice", "2 notices"],
                ["0 warnings", "1 warning", "2 warnings"],
                ["0 unknown", "1 unknown", "2 unknown"],
                ["0 faults", "1 fault", "2 faults"]
            ]
        );
        assert_eq!(Verdict::Fault.counted(1_000_000), "1000000 faults");
    }

    /// Verifies: REQ-STATUS-1. Technique: exhaustive. Oracle: specification.
    ///
    /// The scale of the dashboards' research, §3.3, row for row: its state
    /// numbers, its order and that `Unknown` ranks above `Warning`.
    #[test]
    fn a_verdict_is_the_state_of_the_dashboards_scale_and_worse_is_greater() {
        assert_eq!(
            Verdict::ALL.map(|verdict| (verdict.word(), verdict.state())),
            [
                ("fine", 0),
                ("notice", 1),
                ("warning", 2),
                ("unknown", 3),
                ("fault", 4)
            ]
        );
        for one in Verdict::ALL {
            for other in Verdict::ALL {
                assert_eq!(one.cmp(&other), one.state().cmp(&other.state()));
            }
        }
        assert_eq!(Verdict::ALL.into_iter().max(), Some(Verdict::Fault));
        assert!(Verdict::Unknown > Verdict::Warning);
    }

    /// Verifies: REQ-STATUS-1. Technique: exhaustive. Oracle: specification.
    ///
    /// Each verdict says what it means in one sentence of its own, as
    /// decision 0302 defines it: a fault is what should hold and does not,
    /// to be acted on now; an unknown is a source that could not be read or
    /// is older than its bound; a warning is acted on within days, a notice
    /// on nothing; a fine is within every expectation.
    #[test]
    fn each_verdict_says_what_it_means_as_the_decision_defines_it() {
        let held = [
            (Verdict::Fine, ["within every expectation"].as_slice()),
            (Verdict::Notice, &["no risk now"]),
            (Verdict::Warning, &["within days", "redundancy lost"]),
            (
                Verdict::Unknown,
                &["could not be read", "older than its bound"],
            ),
            (Verdict::Fault, &["should hold does not", "acted on now"]),
        ];
        assert_eq!(held.map(|(verdict, _)| verdict), Verdict::ALL);
        for (verdict, terms) in held {
            let meaning = verdict.meaning();
            assert!(meaning.ends_with('.'), "{meaning}");
            for term in terms {
                assert!(meaning.contains(term), "{verdict:?}: {meaning}");
            }
        }
        let mut meanings = Verdict::ALL.map(Verdict::meaning).to_vec();
        meanings.sort_unstable();
        meanings.dedup();
        assert_eq!(meanings.len(), Verdict::ALL.len());
    }

    /// Verifies: REQ-STATUS-1. Technique: partition. Oracle: specification.
    ///
    /// A notice asks nothing of anyone; a warning, an unknown and a fault
    /// are problems.
    #[test]
    fn only_a_warning_an_unknown_and_a_fault_are_problems() {
        assert_eq!(
            Verdict::ALL.map(Verdict::is_problem),
            [false, false, true, true, true]
        );
    }

    /// Verifies: REQ-STATUS-2. Technique: exhaustive, partition. Oracle: specification.
    ///
    /// Decision 0302's categories, a machine's fifteen in its order and then
    /// the administrator's computer's `build`, each read back from
    /// its word; a word of another case, another category's sense or none
    /// is refused, said with the word.
    #[test]
    fn the_categories_are_read_from_their_words_and_nothing_else() {
        assert_eq!(
            Category::ALL.map(Category::word),
            [
                "machine",
                "image",
                "update",
                "project",
                "health",
                "services",
                "network",
                "time",
                "security",
                "storage",
                "backup",
                "applications",
                "people",
                "hardware",
                "messages",
                "build"
            ]
        );
        for category in Category::ALL {
            assert_eq!(category.word().parse::<Category>(), Ok(category));
        }
        for word in ["Storage", "reliability", "", "storage.pool"] {
            let refused = word.parse::<Category>();
            assert_eq!(
                refused,
                Err(Unlisted {
                    word: word.to_owned()
                })
            );
        }
        assert_eq!(
            "pools"
                .parse::<Category>()
                .map_err(|refused| refused.to_string()),
            Err("\"pools\" is no category of a machine's status".to_owned())
        );
    }
}
