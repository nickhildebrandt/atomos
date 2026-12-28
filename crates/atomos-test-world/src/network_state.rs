// SPDX-License-Identifier: Apache-2.0

//! What a machine's network holds at a moment, as the test daemon says it a
//! line each (docs/boot/testd.md): the machine under test's, asked on its
//! line (`network`, [`Network`]), and the prober's own beside a claim it
//! asked from a network and found failed ("The prober's state beside a
//! failure", [`Probed`]).
//!
//! ```text
//! TESTD network tracked 212 167772
//! TESTD network ruleset<TAB>table inet atomos {
//! TESTD network neighbours failed<TAB>ip: cannot talk to the kernel
//! TESTD network done
//! TESTD probed network namespaces<TAB>probe2
//! TESTD probed network probe2 addresses<TAB>wire UP 172.16.20.254/24
//! TESTD probed network probe2 listening failed<TAB>ss: no such namespace
//! ```
//!
//! (each `<TAB>` a tab)
//! After the speaker's prefix -- `TESTD ` for the machine, `TESTD probed `
//! for the prober ([`Speaker::prefix`]) -- the word [`WORD`], then what the
//! line is of, then ` failed` where that could not be read, and after a tab
//! the line a command printed or why it could not -- escaped as a field is
//! (`atomos_tsv::escape`), as `nft` indents by tabs. The machine's table of
//! connections is said by its two counts alone, and the last of its lines
//! is `done`.
//!
//! The word after the speaker's prefix says what kind of line it is: a
//! verdict ([`crate::answer::Verdict`]) an answer, [`WORD`] one of these.
//! No verdict is [`WORD`], so that no line of a network's state is an
//! answer and no answer is one: `atomos test` counts none of these as a
//! claim's. A line is read from the first `TESTD ` on it, as an answer is,
//! and may end in the carriage return a console adds. The daemon writes the
//! lines, and `atomos test` reads them, by this one definition (§5d rule
//! 28).

use crate::answer::Speaker;
use crate::said::{Connections, after};

/// The word after the speaker's prefix that every line of a network's state
/// says.
pub const WORD: &str = "network";

/// What follows the part a line is of where it could not be read.
const FAILED: &str = " failed";

/// The last line of the machine's network.
const DONE: &str = "done";

/// What the prober's line of the namespaces it made is of.
const NAMESPACES: &str = "namespaces";

/// A part of the machine's network that `network` reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Part {
    /// `tracked`: how full the kernel's connection table is.
    Tracked,
    /// `ruleset`: the firewall's ruleset as `nft list ruleset` prints it.
    Ruleset,
    /// `neighbours`: the neighbours the kernel knows, as `ip neigh show`
    /// prints them.
    Neighbours,
}

impl Part {
    /// Every part, in the order the daemon says them.
    pub const ALL: [Self; 3] = [Self::Tracked, Self::Ruleset, Self::Neighbours];

    /// The word the line says it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Tracked => "tracked",
            Self::Ruleset => "ruleset",
            Self::Neighbours => "neighbours",
        }
    }

    /// The part `word` names, where it names one.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|part| part.word() == word)
    }
}

/// A line of what the machine under test's network holds: `TESTD network`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Network {
    /// `tracked <count> <most>`: the connections the kernel's table holds,
    /// and the most it may, as `tracked` says them too.
    Tracked(Connections),
    /// `ruleset<TAB><line>`: a line of the firewall's ruleset.
    Ruleset(String),
    /// `neighbours<TAB><line>`: a neighbour the kernel knows, with its state.
    Neighbours(String),
    /// `<part> failed<TAB><why>`: a part that could not be read, and why.
    Failed {
        /// The part.
        part: Part,
        /// Why it could not be read.
        why: String,
    },
    /// `done`: the last line.
    Done,
}

impl Network {
    /// The line that says it, without its newline.
    #[must_use]
    pub fn written(&self) -> String {
        let said = match self {
            Self::Tracked(connections) => {
                format!("{} {}", Part::Tracked.word(), connections.written())
            }
            Self::Ruleset(line) => fielded(Part::Ruleset.word(), line),
            Self::Neighbours(line) => fielded(Part::Neighbours.word(), line),
            Self::Failed { part, why } => fielded(&format!("{}{FAILED}", part.word()), why),
            Self::Done => DONE.to_owned(),
        };
        format!("{}{WORD} {said}", Speaker::Machine.prefix())
    }

    /// The line of the machine's network `line` says, where it is one: from
    /// the first `TESTD ` on it, [`WORD`], then a part's word with its
    /// counts or after a tab its one field, or `done`. None for any other
    /// line: an answer, the prober's ([`Probed`]), a part of no name, a
    /// count that is no whole number, a field missing or two.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let text = after(line, Speaker::Machine, WORD)?;
        let Some((head, field)) = text.split_once('\t') else {
            if text == DONE {
                return Some(Self::Done);
            }
            let counts = text.strip_prefix(Part::Tracked.word())?.strip_prefix(' ')?;
            return Connections::read(counts).map(Self::Tracked);
        };
        let field = one(field)?;
        if let Some(part) = head.strip_suffix(FAILED) {
            return Some(Self::Failed {
                part: Part::named(part)?,
                why: field,
            });
        }
        match Part::named(head)? {
            Part::Tracked => None,
            Part::Ruleset => Some(Self::Ruleset(field)),
            Part::Neighbours => Some(Self::Neighbours(field)),
        }
    }
}

/// A part of a namespace the prober stands in that it says beside a
/// failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stood {
    /// `links`: each link with what it received, sent and dropped, as `ip
    /// -s link show` says it.
    Links,
    /// `addresses`: `ip -br addr show`.
    Addresses,
    /// `routes`: `ip route show`.
    Routes,
    /// `neighbours`: `ip neigh show`.
    Neighbours,
    /// `listening`: what listens there, as `ss -l -n -t -u` says it.
    Listening,
}

impl Stood {
    /// Every part, in the order the prober says them.
    pub const ALL: [Self; 5] = [
        Self::Links,
        Self::Addresses,
        Self::Routes,
        Self::Neighbours,
        Self::Listening,
    ];

    /// The word the line says it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Links => "links",
            Self::Addresses => "addresses",
            Self::Routes => "routes",
            Self::Neighbours => "neighbours",
            Self::Listening => "listening",
        }
    }

    /// The part `word` names, where it names one.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|stood| stood.word() == word)
    }
}

/// What a line of the prober's state is of.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Subject {
    /// `namespaces`: the namespaces it made, as `ip netns list` names them.
    Namespaces,
    /// `<namespace> <part>`: a part of a namespace it stands in.
    Namespace {
        /// The namespace's name, escaped as a field is: never empty.
        name: String,
        /// The part.
        part: Stood,
    },
}

/// A line of the prober's own state beside a failure: `TESTD probed
/// network`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probed {
    /// `<subject><TAB><line>`: a line the command printed.
    Printed {
        /// What the line is of.
        subject: Subject,
        /// The line.
        line: String,
    },
    /// `<subject> failed<TAB><why>`: what could not be read, and why.
    Failed {
        /// What could not be read.
        subject: Subject,
        /// Why.
        why: String,
    },
}

impl Probed {
    /// The line that says it, without its newline.
    ///
    /// A namespace's name must not be empty, as no namespace's is: one that
    /// is is written all the same and does not read back.
    #[must_use]
    pub fn written(&self) -> String {
        let (subject, failed, field) = match self {
            Self::Printed { subject, line } => (subject, "", line),
            Self::Failed { subject, why } => (subject, FAILED, why),
        };
        let head = match subject {
            Subject::Namespaces => NAMESPACES.to_owned(),
            Subject::Namespace { name, part } => {
                format!("{} {}", atomos_tsv::escape(name), part.word())
            }
        };
        format!(
            "{}{WORD} {}",
            Speaker::Prober.prefix(),
            fielded(&format!("{head}{failed}"), field)
        )
    }

    /// The line of the prober's state `line` says, where it is one: from the
    /// first `TESTD ` on it, `probed `, [`WORD`], what it is of -- the
    /// namespaces, or a namespace's name and a part of it -- with ` failed`
    /// where that could not be read, and after a tab its one field. None
    /// for any other line: an answer, the machine's ([`Network`]), a part
    /// of no name, a namespace without a name, a field missing or two.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let text = after(line, Speaker::Prober, WORD)?;
        let (head, field) = text.split_once('\t')?;
        let field = one(field)?;
        let (head, failed) = match head.strip_suffix(FAILED) {
            Some(head) => (head, true),
            None => (head, false),
        };
        let subject = if head == NAMESPACES {
            Subject::Namespaces
        } else {
            let (name, part) = head.rsplit_once(' ')?;
            if name.is_empty() {
                return None;
            }
            Subject::Namespace {
                name: atomos_tsv::unescape(name).ok()?.into_owned(),
                part: Stood::named(part)?,
            }
        };
        Some(if failed {
            Self::Failed {
                subject,
                why: field,
            }
        } else {
            Self::Printed {
                subject,
                line: field,
            }
        })
    }
}

/// `head`, a tab, and `field` escaped.
fn fielded(head: &str, field: &str) -> String {
    format!("{head}\t{}", atomos_tsv::escape(field))
}

/// `field` unescaped, where it is one field: no tab in it.
fn one(field: &str) -> Option<String> {
    (!field.contains('\t'))
        .then_some(field)
        .and_then(|field| atomos_tsv::unescape(field).ok())
        .map(std::borrow::Cow::into_owned)
}

#[cfg(test)]
pub(crate) mod tests {
    use proptest::prelude::*;

    use super::{Network, Part, Probed, Stood, Subject, WORD};
    use crate::answer::{Answer, Speaker, Verdict};
    use crate::said::Connections;

    /// The lines of `docs/boot/testd.md` that begin with `begins`.
    fn specified(begins: &str) -> Vec<&'static str> {
        include_str!("../../../docs/boot/testd.md")
            .lines()
            .filter(|line| line.starts_with(begins))
            .collect()
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: syntax. Oracle: specification.
    #[test]
    fn every_line_of_a_network_the_specification_shows_writes_back_as_written() {
        // Oracle: docs/boot/testd.md's examples of `network` and of the
        // prober's state beside a failure, each read and written back
        // character for character.
        let machine = specified("TESTD network ");
        assert!(machine.len() >= 4, "{machine:?}");
        for line in machine {
            let read = Network::read(line).expect("the machine's network");
            assert_eq!(read.written(), line);
        }
        let prober = specified("TESTD probed network ");
        assert_eq!(
            prober
                .iter()
                .map(|line| Probed::read(line))
                .collect::<Vec<_>>(),
            [
                Some(Probed::Printed {
                    subject: Subject::Namespaces,
                    line: "probe2".to_owned(),
                }),
                Some(Probed::Printed {
                    subject: Subject::Namespace {
                        name: "probe2".to_owned(),
                        part: Stood::Addresses,
                    },
                    line: "wire             UP             172.16.20.254/24".to_owned(),
                }),
                Some(Probed::Printed {
                    subject: Subject::Namespace {
                        name: "probe2".to_owned(),
                        part: Stood::Listening,
                    },
                    line: "tcp   LISTEN 0      128    172.16.20.254:7      0.0.0.0:*".to_owned(),
                }),
            ]
        );
        for line in prober {
            assert_eq!(Probed::read(line).expect("read").written(), line);
        }
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition. Oracle: specification.
    #[test]
    fn each_line_of_the_machine_s_network_reads_wherever_a_console_puts_it() {
        // Technique: partition over the five forms and every part, with
        // what a console puts around a line. Oracle: the module's grammar.
        for (line, network) in [
            (
                "[   40.0] atomos-testd[431]: TESTD network tracked 212 167772\r",
                Network::Tracked(Connections {
                    count: 212,
                    most: 167_772,
                }),
            ),
            (
                "TESTD network ruleset\t\\tset atomos_new {",
                Network::Ruleset("\tset atomos_new {".to_owned()),
            ),
            (
                "TESTD network neighbours\t",
                Network::Neighbours(String::new()),
            ),
            ("[ 40.1] TESTD network done", Network::Done),
        ] {
            assert_eq!(Network::read(line), Some(network), "{line:?}");
        }
        for part in Part::ALL {
            let failed = Network::Failed {
                part,
                why: "no such file".to_owned(),
            };
            let line = failed.written();
            assert_eq!(
                line,
                format!("TESTD network {} failed\tno such file", part.word())
            );
            assert_eq!(Network::read(&line), Some(failed));
            assert_eq!(Part::named(part.word()), Some(part));
        }
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: boundary, partition. Oracle:
    /// specification.
    #[test]
    fn a_line_of_the_machine_s_network_cut_short_or_doubled_is_none() {
        // Technique: boundary -- nothing, the prefix alone, each form with
        // a field missing and with one too many, a count past u64 or
        // signed -- and partition of the other kinds of line. Oracle: the
        // module's grammar.
        for none in [
            "",
            "TESTD network",
            "TESTD network ",
            "TESTD network tracked",
            "TESTD network tracked 212",
            "TESTD network tracked 212 167772 1",
            "TESTD network tracked -1 167772",
            "TESTD network tracked 212 18446744073709551616",
            "TESTD network tracked\t212 167772",
            "TESTD network trackedx 212 167772",
            "TESTD network ruleset",
            "TESTD network ruleset table",
            "TESTD network ruleset\ta\tb",
            "TESTD network neighbours failed",
            "TESTD network neighbours failed\twhy\tagain",
            "TESTD network routes\tdefault via 10.0.0.1",
            "TESTD network routes failed\twhy",
            "TESTD network done\t",
            "TESTD network done now",
            "TESTD probed network namespaces\tprobe2",
            "TESTD ok system:hostname/live [hostname:4]",
            "TESTD tracked 212 167772",
            "TESTD ok a:b [x] TESTD network done",
        ] {
            assert_eq!(Network::read(none), None, "{none:?}");
        }
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition, boundary. Oracle:
    /// specification.
    #[test]
    fn each_line_of_the_prober_s_state_reads_and_one_cut_short_is_none() {
        // Technique: partition over what a line is of, every part, printed
        // and failed; boundary -- a namespace named as the namespaces'
        // word, one with a space, one empty, a field missing or two.
        // Oracle: the module's grammar.
        for part in Stood::ALL {
            let printed = Probed::Printed {
                subject: Subject::Namespace {
                    name: "probe2".to_owned(),
                    part,
                },
                line: "x".to_owned(),
            };
            let line = printed.written();
            assert_eq!(
                line,
                format!("TESTD probed network probe2 {}\tx", part.word())
            );
            assert_eq!(Probed::read(&format!("[ 1.0] {line}\r")), Some(printed));
            assert_eq!(Stood::named(part.word()), Some(part));
        }
        for (line, probed) in [
            (
                "TESTD probed network namespaces failed\tip: no netns",
                Probed::Failed {
                    subject: Subject::Namespaces,
                    why: "ip: no netns".to_owned(),
                },
            ),
            (
                "TESTD probed network namespaces links\tx",
                Probed::Printed {
                    subject: Subject::Namespace {
                        name: "namespaces".to_owned(),
                        part: Stood::Links,
                    },
                    line: "x".to_owned(),
                },
            ),
            (
                "TESTD probed network my probe listening failed\t",
                Probed::Failed {
                    subject: Subject::Namespace {
                        name: "my probe".to_owned(),
                        part: Stood::Listening,
                    },
                    why: String::new(),
                },
            ),
        ] {
            assert_eq!(Probed::read(line), Some(probed.clone()), "{line:?}");
            assert_eq!(probed.written(), line);
        }
        for none in [
            "",
            "TESTD probed network",
            "TESTD probed network ",
            "TESTD probed network namespaces",
            "TESTD probed network probe2 links",
            "TESTD probed network  links\tx",
            "TESTD probed network links\tx",
            "TESTD probed network probe2 colours\tx",
            "TESTD probed network probe2 links\ta\tb",
            "TESTD probed network namespaces failed",
            "TESTD network ruleset\tx",
            "TESTD probed failed a:b [x:1]\tno\tfrom=lan",
        ] {
            assert_eq!(Probed::read(none), None, "{none:?}");
        }
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_line_of_a_network_s_state_and_an_answer_are_each_read_by_their_own_kind_alone() {
        // Technique: partition -- each speaker's answers of every verdict,
        // and every line of a network's state. Oracle: the module's rule:
        // the word after the speaker's prefix says the kind, a verdict an
        // answer and `network` a network's state, and no verdict is
        // `network`.
        assert_eq!(Verdict::named(WORD), None);
        for speaker in [Speaker::Machine, Speaker::Prober] {
            for verdict in Verdict::ALL {
                let line = Answer::new(speaker, verdict, "network:x", "network:1").written();
                assert!(Answer::read(&line).is_some(), "{line}");
                assert_eq!(Network::read(&line), None, "{line}");
                assert_eq!(Probed::read(&line), None, "{line}");
            }
        }
        let machine = Network::Ruleset("x".to_owned()).written();
        let prober = Probed::Printed {
            subject: Subject::Namespaces,
            line: "x".to_owned(),
        }
        .written();
        for line in [&machine, &prober] {
            assert_eq!(Answer::read(line), None, "{line}");
        }
        assert!(Network::read(&machine).is_some() && Probed::read(&machine).is_none());
        assert!(Probed::read(&prober).is_some() && Network::read(&prober).is_none());
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: boundary. Oracle: round trip.
    #[test]
    fn a_printed_line_why_and_a_name_hold_any_text_on_one_line() {
        // Technique: boundary -- the four characters a field escapes in
        // each free text. Oracle: the module's grammar: one line, each
        // free text escaped and read back as it was.
        let text = "a\tb\nc\\d\re";
        let network = Network::Failed {
            part: Part::Ruleset,
            why: text.to_owned(),
        };
        assert_eq!(
            network.written(),
            "TESTD network ruleset failed\ta\\tb\\nc\\\\d\\re"
        );
        assert_eq!(Network::read(&network.written()), Some(network));
        let probed = Probed::Printed {
            subject: Subject::Namespace {
                name: text.to_owned(),
                part: Stood::Routes,
            },
            line: text.to_owned(),
        };
        assert_eq!(
            probed.written(),
            "TESTD probed network a\\tb\\nc\\\\d\\re routes\ta\\tb\\nc\\\\d\\re"
        );
        assert_eq!(Probed::read(&probed.written()), Some(probed));
    }

    /// Any line of the machine's network.
    pub(crate) fn a_network() -> impl Strategy<Value = Network> {
        let text = "(?s).{0,32}";
        prop_oneof![
            any::<(u64, u64)>()
                .prop_map(|(count, most)| Network::Tracked(Connections { count, most })),
            text.prop_map(Network::Ruleset),
            text.prop_map(Network::Neighbours),
            (proptest::sample::select(Part::ALL.to_vec()), text)
                .prop_map(|(part, why)| Network::Failed { part, why }),
            Just(Network::Done),
        ]
    }

    /// Any line of the prober's state, a namespace's name never empty.
    pub(crate) fn a_probed() -> impl Strategy<Value = Probed> {
        let subject = prop_oneof![
            Just(Subject::Namespaces),
            ("(?s).{1,16}", proptest::sample::select(Stood::ALL.to_vec()))
                .prop_map(|(name, part)| Subject::Namespace { name, part }),
        ];
        (subject, "(?s).{0,32}", any::<bool>()).prop_map(|(subject, text, failed)| {
            if failed {
                Probed::Failed { subject, why: text }
            } else {
                Probed::Printed {
                    subject,
                    line: text,
                }
            }
        })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: C-TECHNOLOGIES-1. Technique: property. Oracle: round trip.
        #[test]
        fn every_line_of_the_machine_s_network_reads_back_as_itself(network in a_network()) {
            let line = network.written();
            prop_assert!(!line.contains('\n'));
            prop_assert_eq!(Network::read(&line), Some(network));
        }

        /// Verifies: C-TECHNOLOGIES-1. Technique: property. Oracle: round trip.
        #[test]
        fn every_line_of_the_prober_s_state_reads_back_as_itself(probed in a_probed()) {
            let line = probed.written();
            prop_assert!(!line.contains('\n'));
            prop_assert_eq!(Probed::read(&line), Some(probed));
        }

        /// Verifies: C-TECHNOLOGIES-1. Technique: property. Oracle: round trip.
        #[test]
        fn any_text_is_read_or_refused_and_what_is_read_writes_back_the_same(
            line in "(TESTD (probed )?network )?\\PC*\t?\\PC*",
        ) {
            if let Some(network) = Network::read(&line) {
                prop_assert_eq!(Network::read(&network.written()), Some(network));
            }
            if let Some(probed) = Probed::read(&line) {
                prop_assert_eq!(Probed::read(&probed.written()), Some(probed));
            }
        }
    }
}
