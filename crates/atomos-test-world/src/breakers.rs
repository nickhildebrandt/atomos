// SPDX-License-Identifier: Apache-2.0

//! The breakers file (Q-230; docs/boot/testd.md, "How each claim is
//! broken"): how each claim is shown able to fail where its kind does not
//! say, a line a claim -- its id, `commands`, the script that breaks it and
//! the one that mends it; or its id, `wireguard-peer-removed`, the
//! `WireGuard` device and the key of the peer taken from it; or its id,
//! `stopped` or `stopped-alone` ([`Stop`]), the units it stops a space
//! apart, the script run once they are held and stopped and the one run
//! before they are started again, each empty where there is none; each of
//! these with the outcome its fault makes of the claim after it
//! ([`Outcome`], M3.226), and `voter` after that where its breaking takes
//! this server's voter of its cluster ([`Takes::Voter`], decision 0148,
//! amended 2026-12-26); or its id, `refusing`, the module's scripts, the
//! outcome, and the refusal the break provokes, its enforcer, wall and
//! object ([`Provoked`], roadmap M4.97, M4.283); or its id, `unbreakable`
//! and why. Each field in the one escape of a table's column, as a field of
//! the world is (`atomos_tsv::escape`).
//!
//! The build writes it into a test image, and the test daemon reads it
//! there: one form, here, for both. A line is read alone ([`Line::read`]),
//! so that the daemon breaks each claim whose line it reads and the rest as
//! their kinds say.

use atomos_tsv::{UnknownEscape, escape};

use crate::answer::{Outcome, Takes};
use crate::refusal::Provoked;

/// Where a test image carries it.
pub const FILE: &str = "/usr/lib/atomos/breakers";

/// The word of a line of a claim its module's scripts break and mend.
const COMMANDS: &str = "commands";

/// The word of a line of a claim that has no breaker.
const UNBREAKABLE: &str = "unbreakable";

/// The word of a line of a claim broken by a `WireGuard` peer taken away.
const WIREGUARD_PEER_REMOVED: &str = "wireguard-peer-removed";

/// The word of a line of a claim whose breaking provokes a refusal of
/// `AppArmor`'s.
const REFUSING: &str = "refusing";

/// How a breaker's units are stopped once they are held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// By systemd, with the units that require them: `stopped`.
    WithWhatRequiresThem,
    /// By systemd, the units that require them left running:
    /// `stopped-alone`.
    Alone,
}

impl Stop {
    /// Every one there is.
    pub const ALL: [Self; 2] = [Self::WithWhatRequiresThem, Self::Alone];

    /// The word a line of it is written with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::WithWhatRequiresThem => "stopped",
            Self::Alone => "stopped-alone",
        }
    }

    /// The one `word` names, where it names one.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|stop| stop.word() == word)
    }
}

/// How a module breaks a claim of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Module {
    /// A script that breaks it, and one that mends it.
    Commands {
        /// What breaks it.
        breaks: String,
        /// What mends it.
        mends: String,
    },
    /// The peer of `key` taken away from the `WireGuard` device `device`,
    /// and put back as the kernel held it.
    WireguardPeer {
        /// The device's name.
        device: String,
        /// The peer's public key, as `WireGuard` writes it in Base64.
        key: String,
    },
    /// Units held and stopped so, the module's script run once they are
    /// stopped and its script run before they are started again, where it
    /// has one.
    Stopped {
        /// How they are stopped.
        stop: Stop,
        /// The units, each once, in the order the line names them: at least
        /// one, none holding white space.
        units: Vec<String>,
        /// What breaks the rest, where there is anything.
        breaks: Option<String>,
        /// What mends the rest, where there is anything.
        mends: Option<String>,
    },
}

/// How the build says a claim is broken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Breaker {
    /// As its module says, the outcome its fault makes of the claim -- the
    /// breaking taking this server's voter of its cluster, where `voter`.
    Module {
        /// How.
        module: Module,
        /// What its fault makes of the claim (M3.226).
        outcome: Outcome,
        /// Whether it takes this server's voter.
        voter: bool,
    },
    /// The module's scripts, and the refusal of `AppArmor`'s the break
    /// provokes: excused while it is broken, and wanted then (roadmap
    /// M4.97).
    Refusing {
        /// What breaks it.
        breaks: String,
        /// What mends it.
        mends: String,
        /// What its fault makes of the claim (M3.226).
        outcome: Outcome,
        /// The refusal it provokes.
        provoked: Provoked,
    },
    /// None, and why.
    Unbreakable(String),
}

/// A line of the breakers file: a claim, by its id, and how it is broken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// The claim's id.
    pub id: String,
    /// How it is broken.
    pub breaker: Breaker,
}

/// Why a line is no breaker of a claim, by the field that makes it none.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    /// A line of its id alone.
    #[error("a breakers line of a claim's id alone: no way of breaking it follows")]
    Unkinded,
    /// A second field that names no way of breaking a claim.
    #[error(
        "{0:?} is no way of breaking a claim: `commands`, `wireguard-peer-removed`, \
         `stopped`, `stopped-alone`, `refusing` or `unbreakable`"
    )]
    Kind(String),
    /// An outcome's field that names none ([`Outcome`]).
    #[error(
        "{0:?} is no outcome a breaker's fault makes of its claim: `otherwise`, `refused`, \
         `silent` or `stopped`"
    )]
    Outcome(String),
    /// A line of its kind with another number of fields than it has.
    #[error("a `{kind}` line of {given} field(s), and it has {has}")]
    Fields {
        /// Its kind's word.
        kind: &'static str,
        /// How many fields it has.
        given: usize,
        /// How many its kind has.
        has: &'static str,
    },
    /// A line of units stopped that names none.
    #[error("a `{0}` line that names no unit")]
    NoUnit(&'static str),
    /// A field after a module's breaker other than `voter`.
    #[error("{0:?} after a breaker, where only `voter` is written")]
    After(String),
    /// A `refusing` line whose enforcer is none ([`crate::refusal::Enforcer`]).
    #[error("{0:?} is no enforcer of a refusal")]
    Enforcer(String),
    /// A field whose escape is none of the one escape's four.
    #[error("a field holds an escape that is none of the one escape's four")]
    Escape(#[from] UnknownEscape),
}

impl Line {
    /// The line, its fields escaped and a tab between two, ended by a
    /// newline: what [`Line::read`] reads back as the same line.
    #[must_use]
    pub fn written(&self) -> String {
        // The units a space apart, where the breaker stops any: declared
        // before the fields that borrow it.
        let units: String;
        let mut fields: Vec<&str> = vec![&self.id];
        match &self.breaker {
            Breaker::Unbreakable(why) => fields.extend([UNBREAKABLE, why]),
            Breaker::Refusing {
                breaks,
                mends,
                outcome,
                provoked,
            } => {
                fields.extend([REFUSING, breaks.as_str(), mends.as_str(), outcome.word()]);
                fields.extend(provoked.fields());
            }
            Breaker::Module {
                module,
                outcome,
                voter,
            } => {
                match module {
                    Module::Commands { breaks, mends } => {
                        fields.extend([COMMANDS, breaks.as_str(), mends.as_str()]);
                    }
                    Module::WireguardPeer { device, key } => {
                        fields.extend([WIREGUARD_PEER_REMOVED, device.as_str(), key.as_str()]);
                    }
                    Module::Stopped {
                        stop,
                        units: stopped,
                        breaks,
                        mends,
                    } => {
                        units = stopped.join(" ");
                        fields.extend([
                            stop.word(),
                            units.as_str(),
                            breaks.as_deref().unwrap_or_default(),
                            mends.as_deref().unwrap_or_default(),
                        ]);
                    }
                }
                fields.push(outcome.word());
                if *voter {
                    fields.push(Takes::Voter.word());
                }
            }
        }
        let mut out = fields
            .iter()
            .map(|field| escape(field))
            .collect::<Vec<_>>()
            .join("\t");
        out.push('\n');
        out
    }

    /// The line `text`, without its end, read: its fields unescaped, the
    /// units of a breaker that stops them each once.
    ///
    /// # Errors
    ///
    /// [`Unread`], by the field that makes it no breaker of a claim.
    pub fn read(text: &str) -> Result<Self, Unread> {
        let fields = text
            .split('\t')
            .map(|field| atomos_tsv::unescape(field).map(std::borrow::Cow::into_owned))
            .collect::<Result<Vec<String>, _>>()?;
        let [id, kind, rest @ ..] = &fields[..] else {
            return Err(Unread::Unkinded);
        };
        let given = fields.len();
        let (module, outcome, takes) = if *kind == UNBREAKABLE {
            let [why] = rest else {
                return Err(Unread::Fields {
                    kind: UNBREAKABLE,
                    given,
                    has: "3",
                });
            };
            return Ok(Self {
                id: id.clone(),
                breaker: Breaker::Unbreakable(why.clone()),
            });
        } else if *kind == REFUSING {
            let [breaks, mends, outcome, enforcer, wall, object] = rest else {
                return Err(Unread::Fields {
                    kind: REFUSING,
                    given,
                    has: "8",
                });
            };
            return Ok(Self {
                id: id.clone(),
                breaker: Breaker::Refusing {
                    breaks: breaks.clone(),
                    mends: mends.clone(),
                    outcome: outcome_of(outcome)?,
                    provoked: Provoked::of(enforcer, wall, object)
                        .ok_or_else(|| Unread::Enforcer(enforcer.clone()))?,
                },
            });
        } else if *kind == WIREGUARD_PEER_REMOVED {
            let [device, key, outcome, takes @ ..] = rest else {
                return Err(Unread::Fields {
                    kind: WIREGUARD_PEER_REMOVED,
                    given,
                    has: "5, or 6 with `voter`",
                });
            };
            let module = Module::WireguardPeer {
                device: device.clone(),
                key: key.clone(),
            };
            (module, outcome, takes)
        } else if *kind == COMMANDS {
            let [breaks, mends, outcome, takes @ ..] = rest else {
                return Err(Unread::Fields {
                    kind: COMMANDS,
                    given,
                    has: "5, or 6 with `voter`",
                });
            };
            let module = Module::Commands {
                breaks: breaks.clone(),
                mends: mends.clone(),
            };
            (module, outcome, takes)
        } else {
            let stop = Stop::read(kind).ok_or_else(|| Unread::Kind(kind.clone()))?;
            let [units, breaks, mends, outcome, takes @ ..] = rest else {
                return Err(Unread::Fields {
                    kind: stop.word(),
                    given,
                    has: "6, or 7 with `voter`",
                });
            };
            let units = distinct(units);
            if units.is_empty() {
                return Err(Unread::NoUnit(stop.word()));
            }
            let script = |script: &String| (!script.is_empty()).then(|| script.clone());
            let module = Module::Stopped {
                stop,
                units,
                breaks: script(breaks),
                mends: script(mends),
            };
            (module, outcome, takes)
        };
        let outcome = outcome_of(outcome)?;
        let voter = match takes {
            [] => false,
            [takes] if takes == Takes::Voter.word() => true,
            [after, ..] => return Err(Unread::After(after.clone())),
        };
        Ok(Self {
            id: id.clone(),
            breaker: Breaker::Module {
                module,
                outcome,
                voter,
            },
        })
    }
}

/// The outcome `word` names, or why it names none.
fn outcome_of(word: &str) -> Result<Outcome, Unread> {
    Outcome::read(word).ok_or_else(|| Unread::Outcome(word.to_owned()))
}

/// The breakers file of `lines`, a line each in their order.
#[must_use]
pub fn written(lines: &[Line]) -> String {
    lines.iter().map(Line::written).collect()
}

/// The units of a breakers line, each once, in the order it names them.
fn distinct(units: &str) -> Vec<String> {
    let mut each: Vec<String> = Vec::new();
    for unit in units.split_whitespace() {
        if !each.iter().any(|named| named == unit) {
            each.push(unit.to_owned());
        }
    }
    each
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Breaker, Line, Module, Stop, Unread, written};
    use crate::answer::Outcome;
    use crate::refusal::{Enforcer, Provoked};

    /// The line of claim `id` its module breaks as `module`, its fault
    /// making `outcome` of it.
    fn line(id: &str, module: Module, outcome: Outcome, voter: bool) -> Line {
        Line {
            id: id.to_owned(),
            breaker: Breaker::Module {
                module,
                outcome,
                voter,
            },
        }
    }

    /// Units `units`, stopped as `stop`, with the scripts given.
    fn stopped(stop: Stop, units: &[&str], breaks: Option<&str>, mends: Option<&str>) -> Module {
        Module::Stopped {
            stop,
            units: units.iter().map(|unit| (*unit).to_owned()).collect(),
            breaks: breaks.map(str::to_owned),
            mends: mends.map(str::to_owned),
        }
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition -- each kind of line,
    /// each outcome, with `voter` and without. Oracle: specification -- docs/boot/testd.md's
    /// lines, each field where the document puts it.
    #[test]
    fn each_kind_of_line_is_read_as_the_document_writes_it() {
        assert_eq!(
            Line::read(
                "system:hostname/live\tcommands\thostname broken-by-a-test\thostname 'gw01'\t\
                 otherwise"
            ),
            Ok(line(
                "system:hostname/live",
                Module::Commands {
                    breaks: "hostname broken-by-a-test".to_owned(),
                    mends: "hostname 'gw01'".to_owned()
                },
                Outcome::Otherwise,
                false
            ))
        );
        assert_eq!(
            Line::read("system:locale/live\tunbreakable\tthe daemon's own environment"),
            Ok(Line {
                id: "system:locale/live".to_owned(),
                breaker: Breaker::Unbreakable("the daemon's own environment".to_owned())
            })
        );
        assert_eq!(
            Line::read("k3s:running\tcommands\tstop\tstart\tstopped\tvoter"),
            Ok(line(
                "k3s:running",
                Module::Commands {
                    breaks: "stop".to_owned(),
                    mends: "start".to_owned()
                },
                Outcome::Stopped,
                true
            ))
        );
        // A unit named twice is held once; a script empty is none.
        assert_eq!(
            Line::read(
                "ssh:agent\tstopped-alone\ta.service b.socket a.service\t\tsystemctl start c\t\
                 refused"
            ),
            Ok(line(
                "ssh:agent",
                stopped(
                    Stop::Alone,
                    &["a.service", "b.socket"],
                    None,
                    Some("systemctl start c")
                ),
                Outcome::Refused,
                false
            ))
        );
        assert_eq!(
            Line::read("home\tstopped\thome.mount\tumount --lazy /home\t\tsilent\tvoter"),
            Ok(line(
                "home",
                stopped(
                    Stop::WithWhatRequiresThem,
                    &["home.mount"],
                    Some("umount --lazy /home"),
                    None
                ),
                Outcome::Silent,
                true
            ))
        );
        assert_eq!(
            Line::read("zram\tstopped\tdev-zram0.swap\t\t\tstopped"),
            Ok(line(
                "zram",
                stopped(Stop::WithWhatRequiresThem, &["dev-zram0.swap"], None, None),
                Outcome::Stopped,
                false
            ))
        );
        // Each field escaped as the world's are.
        assert_eq!(
            Line::read("a\tunbreakable\tone\\ttwo"),
            Ok(Line {
                id: "a".to_owned(),
                breaker: Breaker::Unbreakable("one\ttwo".to_owned())
            })
        );
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition -- a `WireGuard` peer
    /// taken away, and a refusal provoked with no name. Oracle:
    /// specification -- docs/boot/testd.md's lines, each field where the
    /// document puts it, `-` for a refusal's name it does not have.
    #[test]
    fn a_peer_taken_away_and_a_refusal_provoked_are_read_as_the_document_writes_them() {
        assert_eq!(
            Line::read(
                "area:facet\twireguard-peer-removed\tvpn\t\
                 AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\tsilent"
            ),
            Ok(line(
                "area:facet",
                Module::WireguardPeer {
                    device: "vpn".to_owned(),
                    key: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".to_owned()
                },
                Outcome::Silent,
                false
            ))
        );
        // A refusal of `AppArmor`'s, its object `-` where it names none.
        assert_eq!(
            Line::read("a:b\trefusing\tbreak\tmend\trefused\tapparmor\tatomos-x\t-"),
            Ok(Line {
                id: "a:b".to_owned(),
                breaker: Breaker::Refusing {
                    breaks: "break".to_owned(),
                    mends: "mend".to_owned(),
                    outcome: Outcome::Refused,
                    provoked: Provoked {
                        enforcer: Enforcer::AppArmor,
                        wall: "atomos-x".to_owned(),
                        object: "-".to_owned(),
                    },
                }
            })
        );
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: boundary -- no input, one byte, a
    /// field short and one too many of each kind, `voter` doubled, an
    /// outcome of none -- and partition. Oracle: specification -- each refused by the field that
    /// makes it no breaker.
    #[test]
    fn a_line_that_is_no_breaker_is_refused_by_its_field() {
        assert_eq!(Line::read(""), Err(Unread::Unkinded));
        assert_eq!(
            Line::read("a").map_err(|unread| unread.to_string()),
            Err("a breakers line of a claim's id alone: no way of breaking it follows".to_owned())
        );
        assert_eq!(
            Line::read("a\tstopped-otherwise\tx.service\t\t\tsilent"),
            Err(Unread::Kind("stopped-otherwise".to_owned()))
        );
        assert_eq!(
            Unread::Kind("stopped-otherwise".to_owned()).to_string(),
            "\"stopped-otherwise\" is no way of breaking a claim: `commands`, \
             `wireguard-peer-removed`, `stopped`, `stopped-alone`, `refusing` or \
             `unbreakable`"
        );
        for (text, kind, given) in [
            ("a\tunbreakable", "unbreakable", 2),
            ("a\tunbreakable\twhy\tvoter", "unbreakable", 4),
            ("a\tcommands\tonly a break", "commands", 3),
            ("a\tcommands\tb\tm", "commands", 4),
            (
                "a\twireguard-peer-removed\tvpn\tkey",
                "wireguard-peer-removed",
                4,
            ),
            ("a\trefusing\tb\tm\tp\to\tn", "refusing", 7),
            ("a\trefusing\tb\tm\tsilent\tp\to\tn\tvoter", "refusing", 9),
            ("a\tstopped\ta.service\tx\ty", "stopped", 5),
        ] {
            let refused = Line::read(text).expect_err(text);
            assert!(
                matches!(refused, Unread::Fields { kind: said, given: count, .. } if said == kind && count == given),
                "{text:?}: {refused:?}"
            );
        }
        assert_eq!(
            Line::read("a\tcommands\tonly a break")
                .expect_err("short")
                .to_string(),
            "a `commands` line of 3 field(s), and it has 5, or 6 with `voter`"
        );
        assert_eq!(
            Line::read("a\tcommands\tb\tm\tquiet"),
            Err(Unread::Outcome("quiet".to_owned()))
        );
        assert_eq!(
            Unread::Outcome("quiet".to_owned()).to_string(),
            "\"quiet\" is no outcome a breaker's fault makes of its claim: `otherwise`, \
             `refused`, `silent` or `stopped`"
        );
        assert_eq!(
            Line::read("a\tstopped\t \tx\t\tsilent"),
            Err(Unread::NoUnit("stopped"))
        );
        assert_eq!(
            Unread::NoUnit("stopped-alone").to_string(),
            "a `stopped-alone` line that names no unit"
        );
        assert_eq!(
            Line::read("k3s:node\tcommands\tstop\tstart\tstopped\tvoter\tvoter"),
            Err(Unread::After("voter".to_owned()))
        );
        assert_eq!(
            Line::read("k3s:ready\tcommands\tstop\tstart\tstopped\tworkload")
                .expect_err("workload")
                .to_string(),
            "\"workload\" after a breaker, where only `voter` is written"
        );
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition. Oracle: specification
    /// -- docs/boot/testd.md's lines, written byte for byte.
    #[test]
    fn each_kind_of_line_is_written_as_the_document_shows_it() {
        let lines = [
            line(
                "system:hostname/live",
                Module::Commands {
                    breaks: "hostname broken-by-a-test".to_owned(),
                    mends: "hostname 'gw01'".to_owned(),
                },
                Outcome::Otherwise,
                false,
            ),
            Line {
                id: "system:locale/live".to_owned(),
                breaker: Breaker::Unbreakable("the daemon's own\tenvironment".to_owned()),
            },
            line(
                "memory:zram/swap",
                stopped(
                    Stop::WithWhatRequiresThem,
                    &["dev-zram0.swap"],
                    None,
                    Some("udevadm settle"),
                ),
                Outcome::Stopped,
                true,
            ),
        ];
        assert_eq!(
            written(&lines),
            "system:hostname/live\tcommands\thostname broken-by-a-test\thostname 'gw01'\t\
             otherwise\n\
             system:locale/live\tunbreakable\tthe daemon's own\\tenvironment\n\
             memory:zram/swap\tstopped\tdev-zram0.swap\t\tudevadm settle\tstopped\tvoter\n"
        );
        assert_eq!(written(&[]), "");
        for stop in Stop::ALL {
            assert_eq!(Stop::read(stop.word()), Some(stop));
        }
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: boundary -- a claim's id, a
    /// script that breaks it and one that mends it of 64 KiB each, on one
    /// line. Oracle: round trip -- the format has no bound on a line's
    /// length (an id, a script and a reason are any text, the units any
    /// words), so the longest line is none: one of any length is read back
    /// whole and equal, never cut.
    #[test]
    fn a_line_of_any_length_is_read_back_whole() {
        let long = line(
            &"i".repeat(64 * 1024),
            Module::Commands {
                breaks: "b".repeat(64 * 1024),
                mends: "m".repeat(64 * 1024),
            },
            Outcome::Otherwise,
            true,
        );
        let text = long.written();
        assert_eq!(
            text.len(),
            3 * 64 * 1024 + "\tcommands\t\t\totherwise\tvoter\n".len()
        );
        assert_eq!(Line::read(text.trim_end_matches('\n')), Ok(long));
    }

    /// Any line of the file, as the build may hand one to the writer.
    fn any_line() -> impl Strategy<Value = Line> {
        let script = proptest::option::of(".{1,8}");
        let module = prop_oneof![
            (".*", ".*").prop_map(|(breaks, mends)| Module::Commands { breaks, mends }),
            (".*", ".*").prop_map(|(device, key)| Module::WireguardPeer { device, key }),
            (
                0..Stop::ALL.len(),
                proptest::collection::btree_set("[a-z.@-]{1,8}", 1..4),
                script.clone(),
                script,
            )
                .prop_map(|(stop, units, breaks, mends)| Module::Stopped {
                    stop: Stop::ALL[stop],
                    units: units.into_iter().collect(),
                    breaks,
                    mends,
                }),
        ];
        let outcome = proptest::sample::select(Outcome::ALL.to_vec());
        let breaker = prop_oneof![
            (module, outcome.clone(), any::<bool>()).prop_map(|(module, outcome, voter)| {
                Breaker::Module {
                    module,
                    outcome,
                    voter,
                }
            }),
            ".*".prop_map(Breaker::Unbreakable),
            (
                ".*",
                ".*",
                outcome,
                proptest::sample::select(Enforcer::ALL.to_vec()),
                ".*",
                ".*"
            )
                .prop_map(|(breaks, mends, outcome, enforcer, wall, object)| {
                    Breaker::Refusing {
                        breaks,
                        mends,
                        outcome,
                        provoked: Provoked {
                            enforcer,
                            wall,
                            object,
                        },
                    }
                }),
        ];
        (".*", breaker).prop_map(|(id, breaker)| Line { id, breaker })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: C-TECHNOLOGIES-1. Technique: property. Oracle: round trip
        /// -- every line written is one line, read back as the same line.
        #[test]
        fn what_is_written_is_read_back_as_the_same_line(line in any_line()) {
            let text = line.written();
            prop_assert_eq!(text.matches('\n').count(), 1);
            prop_assert_eq!(Line::read(text.trim_end_matches('\n')), Ok(line));
        }

        /// Verifies: C-TECHNOLOGIES-1. Technique: property. Oracle: round trip
        /// -- whatever line is read is written back and read again as it
        /// was.
        #[test]
        fn whatever_is_read_is_written_and_read_again_as_it_was(
            text in "[a-z \\\\\t-]{0,24}(commands|stopped|unbreakable|voter|refusing|wireguard-peer-removed|otherwise|silent)?[a-z \\\\\t-]{0,24}",
        ) {
            if let Ok(read) = Line::read(&text) {
                let again = read.written();
                prop_assert_eq!(Line::read(again.trim_end_matches('\n')), Ok(read));
            }
        }
    }
}
