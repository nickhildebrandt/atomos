// SPDX-License-Identifier: Apache-2.0

//! A class of packets run through the ruleset, as the kernel runs a packet
//! through it: the chains of the prerouting hook in the order of their
//! priorities, the routing decision, then the input hook's chains for what
//! is addressed to the machine, or the forward and postrouting hooks' for
//! what crosses it ([`Evaluation::arriving`]); and for what the machine
//! sends itself, the routing decision first, then the output hook's chains
//! and the postrouting hook's ([`Evaluation::sending`]). In each chain the
//! rules are taken in order and the first that decides, decides; what no
//! rule decides meets the chain's policy; an `accept` ends the chain and the
//! packet goes on to the next.
//!
//! Every rule splits the class it meets into what its tests hold for and
//! what they do not, so that what comes out is a set of classes, each with
//! one fate: accepted, dropped at a rule or a policy, taken by the SYN
//! proxy, or refused with a reset. What the build cannot know is never
//! guessed:
//!
//! - **A set filled at run time may hold anything.** A set is filled by the
//!   ruleset alone where it is declared `flags constant` -- which the kernel
//!   holds to, letting no program add an element or take one away -- no
//!   rule writes it and no included file fills it; its elements are those
//!   the ruleset gives, none where it gives none. Every other set, elements
//!   given or not, may or may not hold
//!   a packet's value, and both ways are followed -- each path keeping
//!   what it assumed, so that the same set asked again of the same value
//!   answers the same. Where the one program that changes a set at run time
//!   is bounded in what it may put into it ([`Additions`]), a value outside
//!   the set's elements and that bound is known not to be held, and only
//!   the rest is asked.
//!   A set only the output hook's rules write is such a set on an
//!   arriving packet's way, which never meets that hook; so is one the
//!   rules on that way write, but for what the way itself wrote (below).
//! - **A set a rule writes holds what it wrote**, on the way of the packet
//!   it wrote it for, from that rule on: where `update @set { <field> ...
//!   }` matched, the path knows the set holds its value of that field, and
//!   asks anew what it had assumed of the set's other values; where an
//!   update with a meter did not match -- below the meter's ceiling, the
//!   value taken, or the set full, not -- it asks anew all it had assumed
//!   of the set; where one without a meter did not, the set was full and
//!   is as it was.
//! - **A limit or a meter may be over or not**, under [`Load::Any`]; under
//!   [`Load::Within`], every sender stays within every limit and every
//!   set has room: what a property that holds "below the ceilings" asks.
//! - **A connection's mark holds what earlier packets of it left there.**
//!   Each bit some statement of the ruleset sets (`ct mark set ct mark |
//!   <bits>`) may be set or clear as a packet's way meets it, each bit
//!   apart, and both ways are followed -- each path keeping what it
//!   assumed, and what its own statements set; every other bit is clear.
//!   Under [`Load::Within`], a bit set only by statements that stand in
//!   their rule after a test no sender within the limits meets -- a limit
//!   or a meter going over -- is clear too. This rests on **no program of
//!   the image writing a connection's mark**: the ruleset's statements are
//!   the only writers, and a connection the tracker makes as another's
//!   expected one takes that one's mark.
//! - **What a connection has left before the tracker forgets it** (`ct
//!   expiration`) is the tracker's to say as packets come: a test of it is
//!   followed both ways, under either load.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use crate::rules::{
    self, AddressKind, Base, Chain, ChainKind, Field, Hook, Interval, Key, Match, Meter, Policy,
    Rule, Ruleset, Statement, Table, Term, Values, Verdict, families, protocols, states,
};
use crate::space::{
    Atoms, Boundaries, Class, Dimension, Inconsistent, NO_INTERFACE, NO_SOCKET, Space, destination,
    reverse_path,
};

/// The priority of the connection tracker on the prerouting hook: a chain
/// below it sees no connection yet, and one above it sees every packet's.
const TRACKER: i32 = -200;

/// The `ICMPv6` messages the connection tracker leaves untracked as it
/// meets them, whole: a multicast listener's query, report and done, a
/// router's solicitation and advertisement, a neighbour's solicitation and
/// advertisement and an `MLDv2` report (Linux,
/// `nf_conntrack_proto_icmpv6.c`, `noct_valid_new`). One with a bad
/// checksum it calls invalid.
pub const UNTRACKED_ICMPV6: [u128; 8] = [130, 131, 132, 133, 134, 135, 136, 143];

/// The states of a connection the kernel translates a packet of, as a
/// redirect asks ([`Verdict::Redirect`]): its first packet, new, and every
/// one after it, established or related. One the tracker finds invalid or
/// leaves untracked has no connection to translate by. An established or
/// related one may also belong to a connection whose first packet never
/// met the redirect -- one the tracker kept from before the ruleset was
/// loaded -- and goes on untranslated: both are followed.
const TRANSLATED_STATES: [Interval; 3] = [
    Interval {
        first: states::NEW,
        last: states::NEW,
    },
    Interval {
        first: states::ESTABLISHED,
        last: states::ESTABLISHED,
    },
    Interval {
        first: states::RELATED,
        last: states::RELATED,
    },
];

/// The priority at which the kernel reassembles fragments on the
/// prerouting hook, which the connection tracker has it do: a chain below
/// it sees each fragment, one above it whole packets alone.
pub const REASSEMBLY: i32 = -400;

/// The TCP flags whose packets the SYN proxy takes, under [`PROXIED_MASK`]:
/// a handshake's first segment, `syn` alone, and what answers its cookie,
/// `ack` alone (RFC 4987 section 3.6). It takes these whatever kernel it
/// runs in; any other TCP segment goes on to the next rule -- which the
/// evaluation says even where a kernel would take more, so that what it
/// calls accepted never falls short of what may be.
const PROXIED: [u8; 2] = [SYN, ACK];

/// The flags the SYN proxy looks at: `fin`, `syn`, `rst`, `ack`.
const PROXIED_MASK: u8 = 0b1_0111;

/// `syn` among the flags.
const SYN: u8 = 0b10;

/// `ack` among the flags.
const ACK: u8 = 0b1_0000;

/// What a file the ruleset includes holds, as the one who wrote it says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Included<'t> {
    /// Declarations of the table that includes it, its text: sets, limits,
    /// counters, timeouts.
    Declarations(&'t str),
    /// Limits, and redefinitions of the table's variables to them, each to
    /// a limit of the kind of the one the variable named -- over its rate
    /// or within it -- and nothing else, its text: a file a program writes
    /// at start or leaves unwritten, which changes no fate either way, as
    /// the evaluation reads a limit by its kind alone. Anything else is
    /// refused ([`Unmodelled::Redefinition`]).
    Redefinitions(&'t str),
    /// Elements of the named sets of the table and nothing else, which it
    /// fills at run time.
    Elements(Vec<String>),
}

/// What the one program that changes a set at run time may put into it
/// beside the elements the ruleset gives it, as the one who wrote that
/// program says: the bound the evaluation holds the set's lookups to, where
/// it would otherwise take the set as able to hold anything. Within the
/// elements and the bound, whether the set holds a value is asked; outside
/// them, it does not. A set no program adds to is declared constant, the
/// kernel holding it to its elements, and given no bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Additions {
    /// The interfaces of the links the machine joins at run time on a
    /// network the plan does not name: of a set of interfaces' names, any
    /// interface but the loopback and these, the plan's. The obligation of
    /// the writer (roadmap M21.19, not built yet): it adds no interface the
    /// plan names and never the loopback, or the proof is no proof of what
    /// it lets in.
    Joined(Vec<String>),
}

/// How the limits and meters of the ruleset are taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Load {
    /// Each may be over or within, both followed.
    Any,
    /// Every sender within every limit and meter, and every set with room.
    Within,
}

atomos_error::error! {
    /// Why the evaluation cannot model a ruleset: what it would otherwise
    /// pass over.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unmodelled {
        /// A file the ruleset includes that nobody said the content of.
        #[error(
            "line {line}: {path}, which the ruleset includes, is a file nobody says the content of"
        )]
        Unsaid {
            /// Its line.
            line: usize,
            /// Its path.
            path: String,
        },
        /// An included file of declarations that does not read.
        #[error("{path}, which the ruleset includes")]
        Included {
            /// Its path.
            path: String,
            /// Why it does not read.
            #[source]
            source: rules::Error,
        },
        /// An included file of [`Included::Redefinitions`] that holds more
        /// than a limit's redefinition to one of its kind.
        #[error(
            "{path}, which the ruleset includes, may redefine a limit only to one of its kind, and \
             holds {what}"
        )]
        Redefinition {
            /// Its path.
            path: String,
            /// What it holds besides.
            what: String,
        },
        /// A set, a limit or a variable a rule names that its table does not
        /// declare.
        #[error("line {line}: the {what} {name}, which the table does not declare")]
        Undeclared {
            /// The rule's line.
            line: usize,
            /// `set`, `limit` or `variable`.
            what: &'static str,
            /// Its name.
            name: String,
        },
        /// A set said to be bounded at run time that no table declares.
        #[error("the set {set}, said to be bounded at run time, which no table declares")]
        Unknown {
            /// Its name.
            set: String,
        },
        /// A construct the evaluation does not model where it is.
        #[error("line {line}: {what}, which the evaluation does not model")]
        Construct {
            /// The rule's line.
            line: usize,
            /// What, and where.
            what: String,
        },
        /// The evaluation's own sets of packets, which do not hold together: a
        /// class of another evaluation's handed to it, or a set put in a
        /// dimension not its own. It proves nothing then, and goes on with
        /// none of them.
        #[error("the evaluation's own sets of packets do not hold together")]
        Inconsistent(#[from] Inconsistent),
    }
}

/// Where a packet's fate was decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// The table.
    pub table: usize,
    /// The chain, its place in the table.
    pub chain: usize,
    /// The rule, its place in the chain; `None` for the chain's policy.
    pub rule: Option<usize>,
}

/// What became of a class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fate {
    /// Through every chain it met.
    Accepted,
    /// Dropped.
    Dropped(Place),
    /// Taken by the SYN proxy, which answers it itself.
    Proxied(Place),
    /// Refused with a reset: dropped, and its sender answered with a TCP
    /// reset (`reject with tcp reset`).
    Reset(Place),
}

/// What a path assumed of what the build cannot know.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Assumption {
    /// That a set filled at run time held, or did not hold, the packet's
    /// value of `field`.
    Listed {
        /// The table the set is of, its place in the ruleset.
        table: usize,
        /// The set.
        set: String,
        /// The field it was asked about.
        field: Field,
        /// Whether it held it.
        held: bool,
    },
    /// That the limit or meter of the rule at `line` matched, or did not.
    Loaded {
        /// The rule's line.
        line: usize,
        /// Whether it matched.
        matched: bool,
    },
    /// That what the packet carries, tested by the rule at `line`, was the
    /// value the rule compares it with, or was not.
    Carried {
        /// The rule's line.
        line: usize,
        /// Whether it was.
        matched: bool,
    },
    /// That the time the connection had left before the tracker forgets
    /// it, tested by the rule at `line`, was as the rule compares it, or
    /// was not.
    Expiring {
        /// The rule's line.
        line: usize,
        /// Whether it was.
        matched: bool,
    },
    /// That the connection's mark had the bit `bit` set, or clear, as the
    /// packet's way met it: what earlier packets of the connection left.
    Marked {
        /// The bit, of the mark's 32.
        bit: u32,
        /// Whether it was set.
        set: bool,
    },
}

/// A class with the fate it met, and the path's trail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// The packets.
    pub class: Class,
    /// Their fate.
    pub fate: Fate,
    /// What the path assumed and where it was accepted.
    pub trail: Trail,
}

/// What a path assumed of what the build cannot know, and the rules that
/// accepted it, a chain's each.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Trail {
    /// What it assumed, in order: shared by every class its path was split
    /// into, and made anew only where one of them is asked something more,
    /// as a path is split far more often than it assumes.
    pub assumed: Rc<[Assumption]>,
    /// The rules that accepted it, in the order of the chains it met; a
    /// chain whose policy let it through adds none.
    pub accepted_by: Vec<Place>,
    /// The bits of the connection's mark the path's own statements set,
    /// which every later test on it reads set.
    pub marked: u32,
    /// The sets rules on its way wrote, in order: no assumption of run
    /// time, what the path itself did.
    pub written: Rc<[Write]>,
}

/// A set a rule on a path wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Write {
    /// The table the set is of, its place in the ruleset.
    pub table: usize,
    /// The set.
    pub set: String,
    /// The field of the packet it now holds, where the write is known to
    /// have been taken and the value is the field's whole.
    pub holds: Option<Field>,
    /// How many assumptions the path had made before it: what those said
    /// the set did not hold, it may hold now.
    pub after: usize,
}

/// A ruleset made ready to evaluate: its tables, with what they include,
/// its base chains by hook and the space its literals cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluation {
    tables: Vec<Table>,
    /// The sets filled by the ruleset alone, by table and name, with
    /// their elements.
    fixed: BTreeMap<(usize, String), Values>,
    /// The sets changed at run time within a bound, by table and name,
    /// with their elements and what may be added to them.
    bounded: BTreeMap<(usize, String), (Option<Values>, Additions)>,
    space: Space,
    /// The bits of a connection's mark some statement of the ruleset sets:
    /// every other bit is clear on every connection.
    marking: u32,
    /// Those of them some statement sets that no test before it in its rule
    /// keeps from every sender within the limits: under [`Load::Within`],
    /// every other bit is clear on every connection.
    marking_within: u32,
    prerouting: Vec<(usize, usize)>,
    input: Vec<(usize, usize)>,
    forward: Vec<(usize, usize)>,
    output: Vec<(usize, usize)>,
    postrouting: Vec<(usize, usize)>,
}

/// A class on its way, and its trail.
type Path = (Class, Trail);

impl Evaluation {
    /// `ruleset`, with each file it includes as `included` says and each
    /// set `bounded` names changed at run time within its [`Additions`],
    /// ready to evaluate in a space cut by its own literals and by
    /// `boundaries`.
    ///
    /// # Errors
    ///
    /// [`Unmodelled`]: a file nobody said the content of, a set or limit
    /// no table declares, a construct where the evaluation does not model
    /// it, a bound on a set the ruleset itself changes or fixes.
    pub fn new(
        ruleset: &Ruleset,
        included: &[(&str, Included<'_>)],
        bounded: &[(&str, Additions)],
        boundaries: &Boundaries,
    ) -> Result<Self, Unmodelled> {
        let said = |path: &str, line: usize| {
            included
                .iter()
                .find(|(known, _)| *known == path)
                .map(|(_, what)| what)
                .ok_or_else(|| Unmodelled::Unsaid {
                    line,
                    path: path.to_owned(),
                })
        };
        let mut filled: BTreeSet<String> = BTreeSet::new();
        for include in &ruleset.includes {
            match said(&include.path, include.line)? {
                Included::Elements(sets) => filled.extend(sets.iter().cloned()),
                Included::Declarations(_) | Included::Redefinitions(_) => {
                    return Err(Unmodelled::Construct {
                        line: include.line,
                        what: format!("declarations included outside a table, {}", include.path),
                    });
                }
            }
        }
        for (index, table) in ruleset.tables.iter().enumerate() {
            if ruleset.tables[..index]
                .iter()
                .any(|earlier| earlier.name == table.name)
            {
                return Err(Unmodelled::Construct {
                    line: table.line,
                    what: format!(
                        "a second table {}, which nftables merges into the first",
                        table.name
                    ),
                });
            }
        }
        let mut tables = ruleset.tables.clone();
        for table in &mut tables {
            for include in table.includes.clone() {
                match said(&include.path, include.line)? {
                    Included::Declarations(text) => {
                        rules::declarations(text, table).map_err(|source| {
                            Unmodelled::Included {
                                path: include.path.clone(),
                                source,
                            }
                        })?;
                    }
                    Included::Redefinitions(text) => redefined(text, &include.path, table)?,
                    Included::Elements(sets) => filled.extend(sets.iter().cloned()),
                }
            }
            resolved(table)?;
        }
        let mut evaluation = Self {
            fixed: BTreeMap::new(),
            bounded: BTreeMap::new(),
            space: Space::new(&Boundaries::default()),
            marking: 0,
            marking_within: 0,
            prerouting: Vec::new(),
            input: Vec::new(),
            forward: Vec::new(),
            output: Vec::new(),
            postrouting: Vec::new(),
            tables,
        };
        evaluation.hooked()?;
        evaluation.checked(&filled)?;
        evaluation.bound(bounded, &filled)?;
        evaluation.reduced();
        (evaluation.marking, evaluation.marking_within) = evaluation.marks();
        let mut cut = boundaries.clone();
        evaluation.literals(&mut cut);
        cut.intervals.extend([
            (Dimension::Family, Interval::of(families::IPV6)),
            (Dimension::Protocol, Interval::of(protocols::ICMPV6)),
        ]);
        cut.intervals.extend(
            UNTRACKED_ICMPV6
                .iter()
                .map(|kind| (Dimension::IcmpType, Interval::of(*kind))),
        );
        evaluation.space = Space::new(&cut);
        Ok(evaluation)
    }

    /// Each rule's named limit as the evaluation reads it, by its kind
    /// alone -- an anonymous limit over its rate or within it -- and the
    /// tables' limits and variables gone with their names: no fate turns
    /// on a limit's name or rate, so a file of [`Included::Redefinitions`]
    /// leaves the evaluation as it was without it.
    fn reduced(&mut self) {
        for table in &mut self.tables {
            let limits = std::mem::take(&mut table.limits);
            table.variables.clear();
            for term in table
                .chains
                .iter_mut()
                .flat_map(|chain| chain.rules.iter_mut())
                .flat_map(|rule| rule.terms.iter_mut())
            {
                if let Term::Match(Match::NamedLimit(name)) = term {
                    let over = limits
                        .iter()
                        .find(|limit| &limit.name == name)
                        .is_some_and(|limit| limit.over);
                    *term = Term::Match(Match::Limit { over });
                }
            }
        }
    }

    /// The space the evaluation's classes are cut in.
    #[must_use]
    pub fn space(&self) -> &Space {
        &self.space
    }

    /// The rule a place names; `None` for a policy.
    #[must_use]
    pub fn rule(&self, place: &Place) -> Option<&Rule> {
        let chain = &self.tables[place.table].chains[place.chain];
        place.rule.map(|rule| &chain.rules[rule])
    }

    /// The chain a place is in, and its table's name.
    #[must_use]
    pub fn chain(&self, place: &Place) -> (&str, &Chain) {
        let table = &self.tables[place.table];
        (&table.name, &table.chains[place.chain])
    }

    /// Where `outcome`'s fate was decided, as every finding and answer
    /// says it: for one accepted, the last rule that accepted it.
    #[must_use]
    pub fn decision(&self, outcome: &Outcome) -> Decision {
        let (fate, place) = match &outcome.fate {
            Fate::Accepted => ("accepted", outcome.trail.accepted_by.last()),
            Fate::Dropped(place) => ("dropped", Some(place)),
            Fate::Proxied(place) => ("taken by the SYN proxy", Some(place)),
            Fate::Reset(place) => ("refused with a reset", Some(place)),
        };
        let by = match place {
            None => By::Policies,
            Some(place) => self.rule(place).map_or_else(
                || {
                    let (table, chain) = self.chain(place);
                    By::Policy(format!(
                        "the policy of the chain {} of the table {table}",
                        chain.name
                    ))
                },
                |rule| By::Rule {
                    line: rule.line,
                    said: rule.comment.as_ref().map_or_else(
                        || format!("`{}`", rule.text),
                        |comment| format!("`{}` # {comment}", rule.text),
                    ),
                },
            ),
        };
        Decision { fate, by }
    }

    /// What `trail` assumed, as a finding and an answer say it -- each
    /// rule by its text, never by its line, so that the same assumption
    /// reads alike wherever its rule stands: `the set blocked, filled at run
    /// time, holds its ip saddr`, ``the limit of `limit rate 5/second accept`
    /// matches``.
    #[must_use]
    pub fn assumed(&self, trail: &Trail) -> Vec<String> {
        trail
            .assumed
            .iter()
            .map(|assumption| match assumption {
                Assumption::Listed {
                    set, field, held, ..
                } => format!(
                    "the set {set}, filled at run time, {} its {}",
                    if *held { "holds" } else { "does not hold" },
                    field.word()
                ),
                Assumption::Loaded { line, matched } => format!(
                    "the limit of `{}` {}",
                    self.text_at(*line),
                    if *matched {
                        "matches"
                    } else {
                        "does not match"
                    }
                ),
                Assumption::Carried { line, matched } => format!(
                    "what the packet carries {} the value `{}` compares it with",
                    if *matched { "is" } else { "is not" },
                    self.text_at(*line)
                ),
                Assumption::Expiring { line, matched } => format!(
                    "the time the connection has left {} as `{}` compares it",
                    if *matched { "is" } else { "is not" },
                    self.text_at(*line)
                ),
                Assumption::Marked { bit, set } => format!(
                    "the connection's mark, as earlier packets left it, has the bit {bit:#010x} {}",
                    if *set { "set" } else { "clear" }
                ),
            })
            .collect()
    }

    /// The bits of a connection's mark the ruleset's statements set: under
    /// [`Load::Any`], and under [`Load::Within`] -- those a statement sets
    /// that no test before it in its rule keeps from every sender within
    /// the limits.
    fn marks(&self) -> (u32, u32) {
        let (mut any, mut within) = (0, 0);
        for (table, declared) in self.tables.iter().enumerate() {
            for rule in declared.chains.iter().flat_map(|chain| &chain.rules) {
                let mut reached_within = true;
                for term in &rule.terms {
                    match term {
                        Term::Match(test) => {
                            reached_within &= !matches!(
                                self.decided(table, rule.line, test, Load::Within),
                                Decided::Never
                            );
                        }
                        Term::Statement(Statement::ConnectionMark(bits)) => {
                            any |= bits;
                            if reached_within {
                                within |= bits;
                            }
                        }
                        Term::Statement(_) | Term::Verdict(_) => {}
                    }
                }
            }
        }
        (any, within)
    }

    /// The text of the rule at `line`.
    fn text_at(&self, line: usize) -> &str {
        self.tables
            .iter()
            .flat_map(|table| &table.chains)
            .flat_map(|chain| &chain.rules)
            .find(|rule| rule.line == line)
            .map_or("", |rule| rule.text.as_str())
    }

    /// The base chains, by hook, each hook's in the order of their
    /// priorities.
    fn hooked(&mut self) -> Result<(), Unmodelled> {
        let mut hooked: Vec<(i32, Hook, usize, usize)> = Vec::new();
        for (table, declared) in self.tables.iter().enumerate() {
            for (index, chain) in declared.chains.iter().enumerate() {
                let Some(base) = chain.base else { continue };
                // On the output hook, what the machine sends is translated
                // to another destination, and routed again: not followed.
                // On the prerouting hook a redirect is ([`Verdict::Redirect`]).
                if base.kind == ChainKind::Nat && base.hook == Hook::Output {
                    return Err(Unmodelled::Construct {
                        line: chain.line,
                        what: "a translation of destinations".to_owned(),
                    });
                }
                hooked.push((base.priority, base.hook, table, index));
            }
        }
        hooked.sort_by_key(|(priority, ..)| *priority);
        for (_, hook, table, chain) in hooked {
            match hook {
                Hook::Prerouting => self.prerouting.push((table, chain)),
                Hook::Input => self.input.push((table, chain)),
                Hook::Forward => self.forward.push((table, chain)),
                Hook::Output => self.output.push((table, chain)),
                Hook::Postrouting => self.postrouting.push((table, chain)),
            }
        }
        Ok(())
    }

    /// Every rule checked: each set and limit it names declared, each set
    /// it asks about told fixed or filled at run time, and each term and
    /// policy where the evaluation models it.
    fn checked(&mut self, filled: &BTreeSet<String>) -> Result<(), Unmodelled> {
        let mut fixed = BTreeMap::new();
        for (table, declared) in self.tables.iter().enumerate() {
            // What the output hook's rules write, `sending` -- a set the
            // machine's own packet may be put in on its way, and asked of
            // again after -- or every other rule: on an arriving packet's
            // way.
            let writes = |sending: bool| -> BTreeSet<&str> {
                declared
                    .chains
                    .iter()
                    .filter(|chain| {
                        chain.base.is_some_and(|base| base.hook == Hook::Output) == sending
                    })
                    .flat_map(|chain| &chain.rules)
                    .flat_map(|rule| &rule.terms)
                    .filter_map(|term| match term {
                        Term::Match(Match::Update { set, .. }) => Some(set.as_str()),
                        _ => None,
                    })
                    .collect()
            };
            let written_sending = writes(true);
            let written_arriving = writes(false);
            for chain in &declared.chains {
                if let Some(base) = chain.base
                    && base.policy == Policy::Drop
                    && !may_drop(base)
                {
                    return Err(Unmodelled::Construct {
                        line: chain.line,
                        what: DROP_POLICY_UNFOLLOWED.to_owned(),
                    });
                }
                for rule in &chain.rules {
                    for term in &rule.terms {
                        checked_term(declared, &written_sending, rule.line, term, chain.base)?;
                    }
                }
            }
            for set in &declared.sets {
                if set.constant
                    && !filled.contains(&set.name)
                    && !written_sending.contains(set.name.as_str())
                    && !written_arriving.contains(set.name.as_str())
                {
                    let none = if set.key == Key::Interface {
                        Values::Names(Vec::new())
                    } else {
                        Values::Intervals(Vec::new())
                    };
                    fixed.insert(
                        (table, set.name.clone()),
                        set.elements.clone().unwrap_or(none),
                    );
                }
            }
        }
        self.fixed = fixed;
        if let Some((line, written)) = own_way_write_read(&self.tables) {
            return Err(Unmodelled::Construct {
                line,
                what: format!(
                    "the window read on the way of what the machine sends after the rule at line \
                     {written} writes it"
                ),
            });
        }
        Ok(())
    }

    /// Each set `bounded` names, held to its bound: declared by a table,
    /// and neither fixed by the ruleset -- declared constant, the kernel
    /// lets no program change it -- nor written by a rule or filled by an
    /// included file, which a bound of another program's would not hold.
    fn bound(
        &mut self,
        bounded: &[(&str, Additions)],
        filled: &BTreeSet<String>,
    ) -> Result<(), Unmodelled> {
        for (name, additions) in bounded {
            let declared: Vec<(usize, &rules::Set)> = self
                .tables
                .iter()
                .enumerate()
                .filter_map(|(table, declared)| {
                    declared
                        .sets
                        .iter()
                        .find(|set| set.name == *name)
                        .map(|set| (table, set))
                })
                .collect();
            let refused = |line: usize, what: &str| Unmodelled::Construct {
                line,
                what: format!("the set {name}, bounded at run time, {what}"),
            };
            if declared.is_empty() {
                return Err(Unmodelled::Unknown {
                    set: (*name).to_owned(),
                });
            }
            for (table, set) in declared {
                let written = self.tables[table]
                    .chains
                    .iter()
                    .flat_map(|chain| &chain.rules)
                    .flat_map(|rule| &rule.terms)
                    .any(|term| matches!(term, Term::Match(Match::Update { set: written, .. }) if written == name));
                if set.constant {
                    return Err(refused(set.line, "is declared constant"));
                }
                if written || filled.contains(*name) {
                    return Err(refused(
                        set.line,
                        "is written by a rule or an included file",
                    ));
                }
                if set.key != Key::Interface {
                    return Err(refused(set.line, "is given interfaces but holds no names"));
                }
                self.bounded.insert(
                    (table, set.name.clone()),
                    (set.elements.clone(), additions.clone()),
                );
            }
        }
        Ok(())
    }

    /// The atoms of `dimension` a bounded set may hold: its elements', and
    /// those its [`Additions`] may add -- interfaces, which only a set of
    /// names is given ([`Self::bound`]).
    fn may_hold(
        &self,
        dimension: Dimension,
        elements: Option<&Values>,
        additions: &Additions,
    ) -> Result<Atoms, Inconsistent> {
        let atoms = match elements {
            Some(values) => self.atoms(dimension, values)?,
            None => self.space.none(dimension),
        };
        let Additions::Joined(planned) = additions;
        let mut taken = self.space.only(dimension, NO_INTERFACE);
        taken.insert(self.space.interface("lo"));
        for name in planned {
            taken = taken.or(&self.space.matching(name))?;
        }
        atoms.or(&taken.complement())
    }

    /// The boundaries the ruleset's own literals cut the space at, added
    /// to `cut`.
    fn literals(&self, cut: &mut Boundaries) {
        for (_, Additions::Joined(planned)) in self.bounded.values() {
            cut.names.extend(planned.iter().cloned());
        }
        for (table, declared) in self.tables.iter().enumerate() {
            for chain in &declared.chains {
                for rule in &chain.rules {
                    for term in &rule.terms {
                        self.term_literals(table, term, cut);
                    }
                }
            }
        }
    }

    /// The boundaries one term's literals cut the space at.
    fn term_literals(&self, table: usize, term: &Term, cut: &mut Boundaries) {
        match term {
            Term::Match(Match::Field { field, values, .. }) => cut_at(*field, values, cut),
            Term::Match(Match::Concatenation { fields, tuples, .. }) => {
                for tuple in tuples {
                    for (field, values) in fields.iter().zip(tuple) {
                        cut_at(*field, values, cut);
                    }
                }
            }
            Term::Match(Match::Member { field, set, .. }) => {
                let key = (table, set.clone());
                let elements = self.fixed.get(&key).or_else(|| {
                    self.bounded
                        .get(&key)
                        .and_then(|(elements, _)| elements.as_ref())
                });
                if let Some(elements) = elements {
                    cut_at(*field, elements, cut);
                }
            }
            // The flags are a TCP header's, which the SYN proxy reads too; a
            // reset answers TCP alone.
            Term::Match(Match::Flags { .. })
            | Term::Verdict(Verdict::Synproxy | Verdict::Reset) => {
                cut.intervals
                    .push((Dimension::Protocol, Interval::of(protocols::TCP)));
            }
            Term::Statement(Statement::Mark(mark)) => {
                cut.intervals
                    .push((Dimension::Mark, Interval::of((*mark).into())));
            }
            Term::Statement(Statement::MarkByInterface(map)) => {
                for (name, mark) in map {
                    cut.names.push(name.clone());
                    cut.intervals
                        .push((Dimension::Mark, Interval::of((*mark).into())));
                }
            }
            // A TCP header's window, written: the value it takes from there
            // on is an atom of its own.
            Term::Statement(Statement::Window(window)) => {
                cut.intervals
                    .push((Dimension::Protocol, Interval::of(protocols::TCP)));
                cut.intervals
                    .push((Dimension::Window, Interval::of((*window).into())));
            }
            _ => {}
        }
    }

    /// What becomes of the packets of `class` that arrive at the machine:
    /// every fate each of them may meet, with `load`. The connection
    /// tracker gives each a state as it meets it: new, established, related
    /// or invalid -- or, to an `ICMPv6` message it leaves untracked
    /// ([`UNTRACKED_ICMPV6`]), untracked or invalid; `class`'s packets in
    /// any other state never arrive so.
    ///
    /// # Errors
    ///
    /// [`Inconsistent`] where `class` is of another space than the
    /// evaluation's, or its own sets do not hold together: it goes on with
    /// none of them.
    pub fn arriving(&self, class: &Class, load: Load) -> Result<Vec<Outcome>, Inconsistent> {
        self.space.holds(class)?;
        let mut outcomes = Vec::new();
        let states = |given: &[u128]| {
            let intervals: Vec<Interval> = given.iter().map(|state| Interval::of(*state)).collect();
            self.space.covering(Dimension::State, &intervals)
        };
        // What the tracker leaves untracked itself, or finds invalid; every
        // other packet it gives a connection's state, or finds invalid.
        let untracked = self
            .space
            .everything()
            .narrowed(
                Dimension::Family,
                &self
                    .space
                    .covering(Dimension::Family, &[Interval::of(families::IPV6)]),
            )?
            .narrowed(
                Dimension::Protocol,
                &self
                    .space
                    .covering(Dimension::Protocol, &[Interval::of(protocols::ICMPV6)]),
            )?
            .narrowed(
                Dimension::IcmpType,
                &self
                    .space
                    .covering(Dimension::IcmpType, &UNTRACKED_ICMPV6.map(Interval::of)),
            )?;
        let tracked = class.without(&untracked)?.into_iter().map(|tracked| {
            tracked.narrowed(
                Dimension::State,
                &states(&[
                    states::NEW,
                    states::ESTABLISHED,
                    states::RELATED,
                    states::INVALID,
                ]),
            )
        });
        let left = class.and(&untracked)?.map(|left| {
            left.narrowed(
                Dimension::State,
                &states(&[states::UNTRACKED, states::INVALID]),
            )
        });
        let mut initial: Vec<Path> = Vec::new();
        for narrowed in tracked.chain(left) {
            let class = narrowed?;
            if !class.is_empty() {
                initial.push((class, Trail::default()));
            }
        }
        if initial.is_empty() {
            return Ok(outcomes);
        }
        let routed = self.through(&self.prerouting, initial, load, &mut outcomes)?;
        let local = self.space.covering(
            Dimension::Destination,
            &[Interval {
                first: destination::ARRIVAL,
                last: destination::MULTICAST,
            }],
        );
        let none = self.space.only(Dimension::OutputInterface, NO_INTERFACE);
        let mut addressed = Vec::new();
        let mut crossing = Vec::new();
        for (class, assumed) in routed {
            let to_the_machine = class
                .clone()
                .narrowed(Dimension::Destination, &local)?
                .narrowed(Dimension::OutputInterface, &none)?;
            if !to_the_machine.is_empty() {
                addressed.push((to_the_machine, assumed.clone()));
            }
            let across = class
                .narrowed(Dimension::Destination, &local.complement())?
                .narrowed(Dimension::OutputInterface, &none.complement())?;
            if !across.is_empty() {
                crossing.push((across, assumed));
            }
        }
        let accepted = self.through(&self.input, addressed, load, &mut outcomes)?;
        let forwarded = self.through(&self.forward, crossing, load, &mut outcomes)?;
        let left = self.through(&self.postrouting, forwarded, load, &mut outcomes)?;
        for (class, trail) in accepted.into_iter().chain(left) {
            outcomes.push(Outcome {
                class,
                fate: Fate::Accepted,
                trail,
            });
        }
        Ok(outcomes)
    }

    /// What becomes of the packets of `class` that the machine sends
    /// itself, from a socket of a process's or one of the kernel's own:
    /// every fate each of them may meet, with `load`.
    ///
    /// The kernel routes such a packet before its first chain, so that each
    /// chain of the output hook reads the interface it leaves by; it came in
    /// on none. A chain of type `route` that changes what the packet is
    /// routed by -- its mark, the one thing a rule atomos writes changes --
    /// has the kernel route it again: what a chain that sets a mark lets
    /// through may leave by any interface after it, which the evaluation
    /// says rather than guess the routing table. Then the postrouting hook's chains, as for what crosses the
    /// machine. What the destination is to the machine is asked by the
    /// destination alone there (`fib daddr type`; the kernel refuses the
    /// interface a packet came in on in the question): one of the
    /// machine's own addresses is [`destination::ARRIVAL`]'s atom.
    ///
    /// # Errors
    ///
    /// [`Inconsistent`] where `class` is of another space than the
    /// evaluation's, or its own sets do not hold together: it goes on with
    /// none of them.
    pub fn sending(&self, class: &Class, load: Load) -> Result<Vec<Outcome>, Inconsistent> {
        self.space.holds(class)?;
        let mut outcomes = Vec::new();
        let space = &self.space;
        let interfaces = space
            .only(Dimension::OutputInterface, NO_INTERFACE)
            .complement();
        let initial = class
            .clone()
            .narrowed(
                Dimension::State,
                &space.covering(
                    Dimension::State,
                    &[
                        Interval::of(states::NEW),
                        Interval::of(states::ESTABLISHED),
                        Interval::of(states::RELATED),
                        Interval::of(states::INVALID),
                    ],
                ),
            )?
            .narrowed(
                Dimension::InputInterface,
                &space.only(Dimension::InputInterface, NO_INTERFACE),
            )?
            .narrowed(Dimension::OutputInterface, &interfaces)?
            .narrowed(
                Dimension::Destination,
                &space.covering(
                    Dimension::Destination,
                    &[
                        Interval::of(destination::ARRIVAL),
                        Interval::of(destination::BROADCAST),
                        Interval::of(destination::MULTICAST),
                        Interval::of(destination::REMOTE),
                    ],
                ),
            )?;
        if initial.is_empty() {
            return Ok(outcomes);
        }
        let mut paths = vec![(initial, Trail::default())];
        for (table, chain) in &self.output {
            paths = self.chain_of(*table, *chain, paths, load, &mut outcomes)?;
            let routed = &self.tables[*table].chains[*chain];
            let routed_again = routed
                .base
                .is_some_and(|base| base.kind == ChainKind::Route)
                && routed
                    .rules
                    .iter()
                    .flat_map(|rule| &rule.terms)
                    .any(|term| {
                        matches!(
                            term,
                            Term::Statement(Statement::Mark(_) | Statement::MarkByInterface(_))
                        )
                    });
            if routed_again {
                paths = paths
                    .into_iter()
                    .map(|(class, trail)| {
                        Ok((
                            class.set(Dimension::OutputInterface, interfaces.clone())?,
                            trail,
                        ))
                    })
                    .collect::<Result<_, Inconsistent>>()?;
            }
        }
        let left = self.through(&self.postrouting, paths, load, &mut outcomes)?;
        for (class, trail) in left {
            outcomes.push(Outcome {
                class,
                fate: Fate::Accepted,
                trail,
            });
        }
        Ok(outcomes)
    }

    /// `paths` through `chains` in turn: what every chain accepted, the
    /// rest added to `outcomes`.
    fn through(
        &self,
        chains: &[(usize, usize)],
        mut paths: Vec<Path>,
        load: Load,
        outcomes: &mut Vec<Outcome>,
    ) -> Result<Vec<Path>, Inconsistent> {
        for (table, chain) in chains {
            paths = self.chain_of(*table, *chain, paths, load, outcomes)?;
        }
        Ok(paths)
    }

    /// `paths` through one chain: what it accepted, the rest added to
    /// `outcomes`.
    fn chain_of(
        &self,
        table: usize,
        index: usize,
        paths: Vec<Path>,
        load: Load,
        outcomes: &mut Vec<Outcome>,
    ) -> Result<Vec<Path>, Inconsistent> {
        let chain = &self.tables[table].chains[index];
        let mut pending = paths;
        let mut accepted = Vec::new();
        for (number, rule) in chain.rules.iter().enumerate() {
            if pending.is_empty() {
                break;
            }
            if is_inert(rule) && !self.writes_looked_up(table, rule) {
                continue;
            }
            let place = Place {
                table,
                chain: index,
                rule: Some(number),
            };
            let mut next = Vec::new();
            // What each of the rule's tests asks is the same for every
            // path: found by the first that reaches it, kept for the rest.
            let mut asking: Vec<Option<Asking>> = rule.terms.iter().map(|_| None).collect();
            for path in pending {
                self.rule_on(
                    table,
                    (rule, &mut asking),
                    path,
                    load,
                    &place,
                    (&mut next, &mut accepted, outcomes),
                )?;
            }
            pending = next;
        }
        match chain.base.map_or(Policy::Accept, |base| base.policy) {
            Policy::Accept => accepted.extend(pending),
            Policy::Drop => {
                for (class, trail) in pending {
                    outcomes.push(Outcome {
                        class,
                        fate: Fate::Dropped(Place {
                            table,
                            chain: index,
                            rule: None,
                        }),
                        trail,
                    });
                }
            }
        }
        Ok(accepted)
    }

    /// One path through one rule: what goes on to the next rule into
    /// `next`, what the rule accepts into `accepted`, and what it drops,
    /// refuses with a reset or the SYN proxy takes into `outcomes`. `asking`
    /// holds, beside each of the rule's terms, what its test asks once a
    /// path has reached it.
    fn rule_on(
        &self,
        table: usize,
        (rule, asking): (&Rule, &mut [Option<Asking>]),
        path: Path,
        load: Load,
        place: &Place,
        (next, accepted, outcomes): (&mut Vec<Path>, &mut Vec<Path>, &mut Vec<Outcome>),
    ) -> Result<(), Inconsistent> {
        let Some(path) = self.reaching(rule, path, next)? else {
            return Ok(());
        };
        let mut matching = vec![path];
        for (term, kept) in rule.terms.iter().zip(asking.iter_mut()) {
            let mut still = Vec::new();
            for (class, assumed) in matching {
                match term {
                    // What the path's own statements set is the path's:
                    // asked of each, never once for the rule.
                    Term::Match(Match::ConnectionMark { mask, value }) => self.mark_tested(
                        (*mask, *value),
                        (class, assumed),
                        load,
                        (&mut still, next),
                    )?,
                    Term::Match(test @ Match::Update { set, key, meter }) => {
                        let asked = match kept.take() {
                            Some(asked) => asked,
                            None => self.asking(table, rule.line, test, load)?,
                        };
                        let (mut holds, mut fails) = (Vec::new(), Vec::new());
                        asked.tested((class, assumed), (&mut holds, &mut fails))?;
                        *kept = Some(asked);
                        // Where it matched, the set took the value. Where a
                        // meter's did not, it took it below the meter's
                        // ceiling or was full, either; where an update
                        // without one did not, the set was full and is as
                        // it was.
                        let set = (table, set.as_str());
                        // An IPv6 key may be a prefix -- the reader takes
                        // `ip6 saddr and <mask>` and `ip6 daddr and <mask>`
                        // as the address -- which holds no address a lookup
                        // asks about.
                        let whole = (!matches!(key, Field::Ipv6Source | Field::Ipv6Destination))
                            .then_some(*key);
                        still.extend(
                            holds
                                .into_iter()
                                .map(|(class, trail)| (class, written(trail, set, whole))),
                        );
                        if meter.is_some() {
                            next.extend(
                                fails
                                    .into_iter()
                                    .map(|(class, trail)| (class, written(trail, set, None))),
                            );
                        } else {
                            next.extend(fails);
                        }
                    }
                    Term::Match(test) => {
                        let asked = match kept.take() {
                            Some(asked) => asked,
                            None => self.asking(table, rule.line, test, load)?,
                        };
                        asked.tested((class, assumed), (&mut still, next))?;
                        *kept = Some(asked);
                    }
                    Term::Statement(statement) => {
                        self.done(statement, (class, assumed), (&mut still, next))?;
                    }
                    Term::Verdict(Verdict::Accept) => {
                        let mut trail = assumed;
                        trail.accepted_by.push(place.clone());
                        accepted.push((class, trail));
                    }
                    Term::Verdict(Verdict::Drop) => outcomes.push(Outcome {
                        class,
                        fate: Fate::Dropped(place.clone()),
                        trail: assumed,
                    }),
                    Term::Verdict(Verdict::Redirect) => {
                        // What the tracker gives a connection: translated,
                        // addressed to the machine and on to the next chain;
                        // all but a first packet may also be of a
                        // connection the redirect never met, and goes on to
                        // the next rule as what the kernel never translates
                        // does ([`TRANSLATED_STATES`]).
                        let tracked = self.space.covering(Dimension::State, &TRANSLATED_STATES);
                        let translated = class.clone().narrowed(Dimension::State, &tracked)?;
                        if !translated.is_empty() {
                            let mut trail = assumed.clone();
                            trail.accepted_by.push(place.clone());
                            accepted.push((self.redirected(translated)?, trail));
                        }
                        let first = self
                            .space
                            .covering(Dimension::State, &[Interval::of(states::NEW)]);
                        let rest = class.narrowed(Dimension::State, &first.complement())?;
                        if !rest.is_empty() {
                            next.push((rest, assumed));
                        }
                    }
                    Term::Verdict(Verdict::Synproxy) => taken(
                        (&class, assumed),
                        &self.proxied()?,
                        Fate::Proxied(place.clone()),
                        (next, outcomes),
                    )?,
                    // TCP alone reaches it.
                    Term::Verdict(Verdict::Reset) => outcomes.push(Outcome {
                        class,
                        fate: Fate::Reset(place.clone()),
                        trail: assumed,
                    }),
                }
            }
            matching = still;
        }
        // A rule without a verdict: on to the next.
        next.extend(matching);
        Ok(())
    }

    /// The part of `path` that reaches `rule`'s terms: nftables makes a
    /// reset's rule TCP's alone, by a test of the protocol the kernel meets
    /// before any statement of the rule, so a packet of another goes on to
    /// the next rule, into `next`, as if the rule were not there (the
    /// kernel's oracle, `tests/rule_evaluation.rs`); none where none is
    /// left.
    fn reaching(
        &self,
        rule: &Rule,
        path: Path,
        next: &mut Vec<Path>,
    ) -> Result<Option<Path>, Inconsistent> {
        if !rule.terms.contains(&Term::Verdict(Verdict::Reset)) {
            return Ok(Some(path));
        }
        let tcp = self.points(Dimension::Protocol, &[protocols::TCP], false)?;
        let (class, trail) = path;
        next.extend(
            class
                .without(&tcp)?
                .into_iter()
                .map(|rest| (rest, trail.clone())),
        );
        Ok(class.and(&tcp)?.map(|on| (on, trail)))
    }

    /// A test of the connection's mark on `path`: a packet of no connection
    /// has none, and the kernel ends the rule there, into `fails`; the rest
    /// is held to the bits of the mask ([`Self::marked`]).
    fn mark_tested(
        &self,
        (mask, value): (u32, u32),
        (class, assumed): Path,
        load: Load,
        (holds, fails): (&mut Vec<Path>, &mut Vec<Path>),
    ) -> Result<(), Inconsistent> {
        let tracked = self.tracked()?;
        fails.extend(
            class
                .without(&tracked)?
                .into_iter()
                .map(|rest| (rest, assumed.clone())),
        );
        if let Some(on) = class.and(&tracked)? {
            self.marked((mask, value), (on, assumed), load, (holds, fails));
        }
        Ok(())
    }

    /// Whether `rule` writes a set a rule of table `table` looks up: what
    /// it writes may change a later rule's answer, so it is followed even
    /// where it changes nothing else.
    fn writes_looked_up(&self, table: usize, rule: &Rule) -> bool {
        let looked_up = |name: &str| {
            self.tables[table]
                .chains
                .iter()
                .flat_map(|chain| &chain.rules)
                .flat_map(|rule| &rule.terms)
                .any(|term| matches!(term, Term::Match(Match::Member { set, .. }) if set == name))
        };
        rule.terms
            .iter()
            .any(|term| matches!(term, Term::Match(Match::Update { set, .. }) if looked_up(set)))
    }

    /// What `test`, of the rule on `line` of `table`, asks of every path
    /// that reaches it under `load`.
    fn asking(
        &self,
        table: usize,
        line: usize,
        test: &Match,
        load: Load,
    ) -> Result<Asking, Inconsistent> {
        Ok(Asking {
            region: self.region(table, test)?,
            certain: self.certain(table, test)?,
            decided: self.decided(table, line, test, load),
        })
    }

    /// A test of the connection's mark on a path whose packets have a
    /// connection: where every bit of `mask` is as `value` has it, into
    /// `holds`, and where one is not, into `fails`. A bit the path's own
    /// statements set is set; one it assumed is as it assumed; one no
    /// statement sets under `load` is clear; any other is asked, bit by bit,
    /// both answers followed.
    fn marked(
        &self,
        (mask, value): (u32, u32),
        (class, mut trail): Path,
        load: Load,
        (holds, fails): (&mut Vec<Path>, &mut Vec<Path>),
    ) {
        let marking = match load {
            Load::Any => self.marking,
            Load::Within => self.marking_within,
        };
        for bit in (0..32)
            .map(|shift| 1_u32 << shift)
            .filter(|bit| mask & bit != 0)
        {
            let wanted = value & bit != 0;
            let known = if trail.marked & bit != 0 {
                Some(true)
            } else if marking & bit == 0 {
                Some(false)
            } else {
                trail
                    .assumed
                    .iter()
                    .find_map(|assumption| match assumption {
                        Assumption::Marked { bit: of, set } if *of == bit => Some(*set),
                        _ => None,
                    })
            };
            match known {
                Some(set) if set == wanted => {}
                Some(_) => {
                    fails.push((class, trail));
                    return;
                }
                None => {
                    let question = Assumption::Marked { bit, set: wanted };
                    let mut other = trail.clone();
                    other.assumed = with(&other.assumed, answered(&question, false));
                    fails.push((class.clone(), other));
                    trail.assumed = with(&trail.assumed, answered(&question, true));
                }
            }
        }
        holds.push((class, trail));
    }

    /// The class of every packet of a connection the tracker follows: new,
    /// established or related -- not invalid, and not untracked. A test of
    /// a connection's mark or of the time it has left holds of no other: a
    /// packet of no connection has neither, and the kernel ends the rule.
    fn tracked(&self) -> Result<Class, Inconsistent> {
        self.points(
            Dimension::State,
            &[states::NEW, states::ESTABLISHED, states::RELATED],
            false,
        )
    }

    /// `class` redirected ([`Verdict::Redirect`]): addressed to the machine,
    /// at its address on the interface it came in on -- of which the plan
    /// names none, so any -- and leaving by no interface.
    fn redirected(&self, class: Class) -> Result<Class, Inconsistent> {
        let space = &self.space;
        let arrival = space.covering(
            Dimension::Destination,
            &[Interval::of(destination::ARRIVAL)],
        );
        let nowhere = space.only(Dimension::OutputInterface, NO_INTERFACE);
        let addressed = class.set(Dimension::Destination, arrival)?;
        let kept = addressed.set(Dimension::OutputInterface, nowhere)?;
        kept.set(
            Dimension::Ipv4Destination,
            space.all(Dimension::Ipv4Destination),
        )
    }

    /// The class the SYN proxy takes: TCP segments of the [`PROXIED`]
    /// flags.
    fn proxied(&self) -> Result<Class, Inconsistent> {
        let mut atoms = self.space.none(Dimension::Flags);
        for atom in 0..self.space.size(Dimension::Flags) {
            let bits = self.space.interval(Dimension::Flags, atom).first;
            if PROXIED
                .iter()
                .any(|flags| bits & u128::from(PROXIED_MASK) == u128::from(*flags))
            {
                atoms.insert(atom);
            }
        }
        self.points(Dimension::Protocol, &[protocols::TCP], false)?
            .narrowed(Dimension::Flags, &atoms)
    }

    /// The classes a test's fields hold for, before what is known only at
    /// run time: for a test of a set filled at run time, of a limit or a
    /// meter, what the field implies alone.
    fn region(&self, table: usize, test: &Match) -> Result<Vec<Class>, Inconsistent> {
        let everything = self.space.everything();
        Ok(match test {
            Match::Field {
                field,
                negated,
                values,
            } => {
                let (dimension, _) = dimension_of(*field);
                let mut atoms = self.atoms(dimension, values)?;
                if *negated {
                    atoms = atoms.complement();
                }
                vec![self.implied(everything.narrowed(dimension, &atoms)?, *field)?]
            }
            Match::Concatenation {
                fields,
                negated,
                tuples,
            } => self.concatenated(fields, *negated, tuples)?,
            Match::Member {
                field,
                negated,
                set,
            } => {
                let (dimension, _) = dimension_of(*field);
                let key = (table, set.clone());
                if let Some(elements) = self.fixed.get(&key) {
                    let mut atoms = self.atoms(dimension, elements)?;
                    if *negated {
                        atoms = atoms.complement();
                    }
                    return Ok(vec![
                        self.implied(everything.narrowed(dimension, &atoms)?, *field)?,
                    ]);
                }
                match self.bounded.get(&key) {
                    // In it only where it may hold the value; not in it
                    // anywhere, some of it known ([`Self::certain`]).
                    Some((elements, additions)) if !*negated => {
                        let atoms = self.may_hold(dimension, elements.as_ref(), additions)?;
                        vec![self.implied(everything.narrowed(dimension, &atoms)?, *field)?]
                    }
                    _ => vec![self.implied(everything, *field)?],
                }
            }
            Match::Flags {
                mask,
                value,
                negated,
            } => {
                let mut atoms = self.space.none(Dimension::Flags);
                for atom in 0..self.space.size(Dimension::Flags) {
                    let bits = self.space.interval(Dimension::Flags, atom).first;
                    if (bits & u128::from(*mask) == u128::from(*value)) != *negated {
                        atoms.insert(atom);
                    }
                }
                vec![
                    self.points(Dimension::Protocol, &[protocols::TCP], false)?
                        .narrowed(Dimension::Flags, &atoms)?,
                ]
            }
            Match::Fragment => vec![self.fragments(families::IPV4)?],
            Match::Ipv6Fragment => vec![self.fragments(families::IPV6)?],
            Match::Destination {
                per_interface,
                negated,
                kinds,
            } => {
                let points: Vec<u128> = kinds
                    .iter()
                    .flat_map(|kind| destinations(*kind, *per_interface))
                    .collect();
                vec![self.points(Dimension::Destination, &points, *negated)?]
            }
            Match::Source { negated, .. } => {
                vec![self.points(Dimension::Source, &[0], *negated)?]
            }
            Match::ReversePathMissing { strict } => vec![self.reverse_path_missing(*strict)?],
            Match::Update { key, .. } => vec![self.implied(everything, *key)?],
            Match::Limit { .. }
            | Match::NamedLimit(_)
            | Match::LimitOf(_)
            | Match::Carried { .. } => vec![everything],
            Match::ConnectionMark { .. } | Match::Expiration { .. } => vec![self.tracked()?],
        })
    }

    /// The packets a test of no reverse path holds for: those of none, and
    /// where it is `strict`, those of a loose one as well.
    fn reverse_path_missing(&self, strict: bool) -> Result<Class, Inconsistent> {
        let points: &[u128] = if strict {
            &[reverse_path::LOOSE, reverse_path::NONE]
        } else {
            &[reverse_path::NONE]
        };
        self.points(Dimension::ReversePath, points, false)
    }

    /// The packets a test holds for whatever run time holds, where it asks
    /// the run time of others: a set changed at run time within a bound is
    /// known not to hold a value outside its elements and the bound, so
    /// that a test of not being in it holds there without asking.
    fn certain(&self, table: usize, test: &Match) -> Result<Option<Class>, Inconsistent> {
        let Match::Member {
            field,
            negated: true,
            set,
        } = test
        else {
            return Ok(None);
        };
        let Some((elements, additions)) = self.bounded.get(&(table, set.clone())) else {
            return Ok(None);
        };
        let (dimension, _) = dimension_of(*field);
        let outside = self
            .may_hold(dimension, elements.as_ref(), additions)?
            .complement();
        Ok(Some(self.space.everything().narrowed(dimension, &outside)?))
    }

    /// The class of every fragment of `family`'s packets: a test of
    /// IPv4's fragments holds of no IPv6 packet, nor IPv6's of an IPv4 one.
    fn fragments(&self, family: u128) -> Result<Class, Inconsistent> {
        self.points(Dimension::Fragment, &[1], false)?.narrowed(
            Dimension::Family,
            &self
                .space
                .covering(Dimension::Family, &[Interval::of(family)]),
        )
    }

    /// `class` held to what reading `field` implies: an IPv4 address of
    /// the family, a TCP port of the protocol.
    fn implied(&self, class: Class, field: Field) -> Result<Class, Inconsistent> {
        let (_, implied) = dimension_of(field);
        implied
            .into_iter()
            .try_fold(class, |class, (dimension, intervals)| {
                class.narrowed(dimension, &self.space.covering(dimension, &intervals))
            })
    }

    /// The classes a concatenation holds for: one of its tuples, or,
    /// `negated`, none of them, where its fields are read at all.
    fn concatenated(
        &self,
        fields: &[Field],
        negated: bool,
        tuples: &[Vec<Values>],
    ) -> Result<Vec<Class>, Inconsistent> {
        let read = fields
            .iter()
            .try_fold(self.space.everything(), |class, field| {
                self.implied(class, *field)
            })?;
        let mut listed: Vec<Class> = Vec::new();
        for tuple in tuples {
            let class =
                fields
                    .iter()
                    .zip(tuple)
                    .try_fold(read.clone(), |class, (field, values)| {
                        let (dimension, _) = dimension_of(*field);
                        class.narrowed(dimension, &self.atoms(dimension, values)?)
                    })?;
            if !class.is_empty() {
                listed.push(class);
            }
        }
        if negated {
            read.without_all(&listed)
        } else {
            Ok(listed)
        }
    }

    /// The class of every packet whose `dimension` is one of `points`, or,
    /// `negated`, none of them.
    fn points(
        &self,
        dimension: Dimension,
        points: &[u128],
        negated: bool,
    ) -> Result<Class, Inconsistent> {
        let intervals: Vec<Interval> = points.iter().map(|point| Interval::of(*point)).collect();
        let mut atoms = self.space.covering(dimension, &intervals);
        if negated {
            atoms = atoms.complement();
        }
        self.space.everything().narrowed(dimension, &atoms)
    }

    /// The atoms of `dimension` that `values` name.
    fn atoms(&self, dimension: Dimension, values: &Values) -> Result<Atoms, Inconsistent> {
        match values {
            Values::Names(names) if dimension == Dimension::SocketUser => {
                let mut atoms = self.space.none(dimension);
                for name in names {
                    atoms.insert(self.space.account(name));
                }
                Ok(atoms)
            }
            Values::Names(names) => {
                let mut atoms = self.space.none(dimension);
                for name in names {
                    atoms = atoms.or(&self.space.matching(name))?;
                }
                Ok(atoms)
            }
            Values::Intervals(intervals) => Ok(self.space.covering(dimension, intervals)),
        }
    }

    /// Whether what a test asks beyond its fields holds: always, never, or
    /// a question of run time.
    fn decided(&self, table: usize, line: usize, test: &Match, load: Load) -> Decided {
        let loaded = |within: bool| match load {
            Load::Within if within => Decided::Always,
            Load::Within => Decided::Never,
            Load::Any => Decided::Asked(Assumption::Loaded {
                line,
                matched: true,
            }),
        };
        match test {
            Match::Member {
                field,
                negated,
                set,
            } if !self.fixed.contains_key(&(table, set.clone())) => {
                Decided::Asked(Assumption::Listed {
                    table,
                    set: set.clone(),
                    field: *field,
                    // Whether the set holds the value is asked; a `!=` test
                    // holds where it does not.
                    held: !*negated,
                })
            }
            Match::Update { meter, .. } => {
                loaded(!matches!(meter, Some(Meter::RateOver | Meter::CountOver)))
            }
            // A named limit is one of these by now, of its kind
            // ([`Self::reduced`]).
            Match::Limit { over } => loaded(!*over),
            // What a packet carries is no field of the space and no load:
            // under either load both answers are followed.
            Match::Carried { .. } => Decided::Asked(Assumption::Carried {
                line,
                matched: true,
            }),
            // What a connection has left is the tracker's to say as packets
            // come, and no load's: under either, both answers are followed.
            Match::Expiration { .. } => Decided::Asked(Assumption::Expiring {
                line,
                matched: true,
            }),
            _ => Decided::Always,
        }
    }

    /// A statement done on a path: what it goes on with into `still`, and
    /// what leaves the rule, where the statement cannot be done, into
    /// `next`.
    fn done(
        &self,
        statement: &Statement,
        (class, assumed): Path,
        (still, next): (&mut Vec<Path>, &mut Vec<Path>),
    ) -> Result<(), Inconsistent> {
        let space = &self.space;
        match statement {
            Statement::Notrack => still.push((
                class.set(
                    Dimension::State,
                    space.covering(Dimension::State, &[Interval::of(states::UNTRACKED)]),
                )?,
                assumed,
            )),
            Statement::Mark(mark) => still.push((
                class.set(
                    Dimension::Mark,
                    space.covering(Dimension::Mark, &[Interval::of((*mark).into())]),
                )?,
                assumed,
            )),
            Statement::MarkByInterface(map) => {
                let mut rest = class;
                for (name, mark) in map {
                    let interface = space.matching(name);
                    let on = rest
                        .clone()
                        .narrowed(Dimension::InputInterface, &interface)?;
                    if !on.is_empty() {
                        let marked =
                            space.covering(Dimension::Mark, &[Interval::of((*mark).into())]);
                        still.push((on.set(Dimension::Mark, marked)?, assumed.clone()));
                    }
                    rest = rest.narrowed(Dimension::InputInterface, &interface.complement())?;
                }
                // An interface the map does not hold ends the rule there.
                if !rest.is_empty() {
                    next.push((rest, assumed));
                }
            }
            // nftables gives the write the dependency of its header, `meta
            // l4proto tcp`, a test of the rule: what is not TCP ends the rule
            // there.
            Statement::Window(window) => {
                let tcp = space.covering(Dimension::Protocol, &[Interval::of(protocols::TCP)]);
                let other = class
                    .clone()
                    .narrowed(Dimension::Protocol, &tcp.complement())?;
                let written = class.narrowed(Dimension::Protocol, &tcp)?;
                if !written.is_empty() {
                    let window =
                        space.covering(Dimension::Window, &[Interval::of((*window).into())]);
                    still.push((written.set(Dimension::Window, window)?, assumed.clone()));
                }
                if !other.is_empty() {
                    next.push((other, assumed));
                }
            }
            Statement::ConnectionMark(bits) => {
                let tracked = self.tracked()?;
                // A packet of no connection has no mark to read: the kernel
                // ends the rule there.
                next.extend(
                    class
                        .without(&tracked)?
                        .into_iter()
                        .map(|rest| (rest, assumed.clone())),
                );
                if let Some(on) = class.and(&tracked)? {
                    let mut trail = assumed;
                    trail.marked |= bits;
                    still.push((on, trail));
                }
            }
            Statement::Counter
            | Statement::Log
            | Statement::Timeout(_)
            | Statement::ClampSegment
            | Statement::Masquerade => still.push((class, assumed)),
        }
        Ok(())
    }
}

/// Where a class's fate was decided: its fate, and what decided it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// `accepted`, `dropped`, `taken by the SYN proxy` or `refused with a
    /// reset`.
    pub fate: &'static str,
    /// What decided it.
    pub by: By,
}

impl Decision {
    /// The deciding rule's line in the ruleset; none for a policy.
    #[must_use]
    pub const fn line(&self) -> Option<usize> {
        match self.by {
            By::Rule { line, .. } => Some(line),
            By::Policy(_) | By::Policies => None,
        }
    }
}

/// As a finding says it: ``dropped at line 13 of the ruleset (`drop`)``,
/// `dropped by the policy of the chain forward of the table atomos`, or
/// `accepted through every chain's policy`.
impl std::fmt::Display for Decision {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.by {
            By::Rule { line, said } => write!(
                formatter,
                "{} at line {line} of the ruleset ({said})",
                self.fate
            ),
            By::Policy(said) => write!(formatter, "{} by {said}", self.fate),
            By::Policies => write!(formatter, "{} through {}", self.fate, self.by),
        }
    }
}

/// What decided a class's fate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum By {
    /// A rule: its line, and its text with its comment, `` `<text>` #
    /// <comment> ``.
    Rule {
        /// Its line in the ruleset.
        line: usize,
        /// Its text, and its comment where it has one.
        said: String,
    },
    /// A chain's policy, said by its chain and table: `the policy of the
    /// chain forward of the table atomos`.
    Policy(String),
    /// Every chain's policy, no rule having accepted it.
    Policies,
}

/// What decided, known by what it is wherever it stands -- never by its
/// line: `` `<text>` # <comment> ``, `the policy of the chain forward of
/// the table atomos`, or `every chain's policy`.
impl std::fmt::Display for By {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rule { said, .. } | Self::Policy(said) => formatter.write_str(said),
            Self::Policies => formatter.write_str("every chain's policy"),
        }
    }
}

/// What `fib daddr` answers `kind` for, asked with the interface the
/// packet came in on where `per_interface`: an address of the machine's on
/// another interface is unicast to that question.
fn destinations(kind: AddressKind, per_interface: bool) -> Vec<u128> {
    match (kind, per_interface) {
        (AddressKind::Local, true) => vec![destination::ARRIVAL],
        (AddressKind::Local, false) => vec![destination::ARRIVAL, destination::ELSEWHERE],
        (AddressKind::Broadcast, _) => vec![destination::BROADCAST],
        (AddressKind::Multicast, _) => vec![destination::MULTICAST],
        (AddressKind::Unicast, true) => vec![destination::ELSEWHERE, destination::REMOTE],
        (AddressKind::Unicast, false) => vec![destination::REMOTE],
    }
}

/// The boundaries `values` of `field` cut the space at, and those of what
/// reading `field` implies, added to `cut`.
fn cut_at(field: Field, values: &Values, cut: &mut Boundaries) {
    let (dimension, implied) = dimension_of(field);
    for (dimension, intervals) in implied {
        cut.intervals
            .extend(intervals.iter().map(|interval| (dimension, *interval)));
    }
    match values {
        Values::Names(names) if dimension == Dimension::SocketUser => {
            cut.accounts.extend(names.iter().cloned());
        }
        Values::Names(names) => cut.names.extend(names.iter().cloned()),
        Values::Intervals(intervals) => cut
            .intervals
            .extend(intervals.iter().map(|interval| (dimension, *interval))),
    }
}

/// What a test decides beyond its fields.
enum Decided {
    Always,
    Never,
    Asked(Assumption),
}

/// What one test asks, the same of every path that reaches it: the classes
/// its fields hold in, where it holds without asking, and whether what it
/// asks beyond its fields holds. Found once per rule a chain is gone
/// through by, not once per path, as many paths reach a rule a tunnel's
/// prefixes split them into (attack-r7-1).
struct Asking {
    region: Vec<Class>,
    certain: Option<Class>,
    decided: Decided,
}

impl Asking {
    /// The test of a path: where it holds into `holds`, where not into
    /// `fails`.
    fn tested(
        &self,
        (class, assumed): Path,
        (holds, fails): (&mut Vec<Path>, &mut Vec<Path>),
    ) -> Result<(), Inconsistent> {
        let Self {
            region,
            certain,
            decided,
        } = self;
        let mut inside = Vec::new();
        let mut left = vec![class];
        for part in region {
            let mut outside = Vec::new();
            for class in left {
                if let Some(both) = class.and(part)? {
                    inside.push(both);
                    outside.extend(class.without(part)?);
                } else {
                    outside.push(class);
                }
            }
            left = outside;
        }
        for class in left {
            fails.push((class, assumed.clone()));
        }
        let mut asked = Vec::new();
        for class in inside {
            match certain {
                Some(known) => {
                    if let Some(both) = class.and(known)? {
                        holds.push((both, assumed.clone()));
                    }
                    asked.extend(class.without(known)?);
                }
                None => asked.push(class),
            }
        }
        for class in asked {
            match decided {
                Decided::Always => holds.push((class, assumed.clone())),
                Decided::Never => fails.push((class, assumed.clone())),
                Decided::Asked(question) => {
                    let known = match question {
                        Assumption::Listed {
                            table, set, field, ..
                        } => listed(&assumed, (*table, set), *field),
                        Assumption::Loaded { .. }
                        | Assumption::Carried { .. }
                        | Assumption::Expiring { .. }
                        | Assumption::Marked { .. } => None,
                    };
                    let holding = match question {
                        Assumption::Listed { held, .. } => *held,
                        Assumption::Loaded { .. }
                        | Assumption::Carried { .. }
                        | Assumption::Expiring { .. }
                        | Assumption::Marked { .. } => true,
                    };
                    match known {
                        Some(listed) if listed == holding => holds.push((class, assumed.clone())),
                        Some(_) => fails.push((class, assumed.clone())),
                        None => {
                            for (answer, into) in [(true, &mut *holds), (false, &mut *fails)] {
                                let more = Trail {
                                    assumed: assumed
                                        .assumed
                                        .iter()
                                        .cloned()
                                        .chain([answered(question, answer)])
                                        .collect(),
                                    accepted_by: assumed.accepted_by.clone(),
                                    marked: assumed.marked,
                                    written: assumed.written.clone(),
                                };
                                into.push((class.clone(), more));
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// `trail` once a rule wrote the set `set` of table `table`: holding the
/// packet's value of `holds` where the write is known to have been taken,
/// and what the path assumed the set did not hold asked anew -- a write
/// takes nothing out. Shared as it was where the write tells nothing.
fn written(trail: Trail, (table, set): (usize, &str), holds: Option<Field>) -> Trail {
    let unheld = trail.assumed.iter().any(|assumption| {
        matches!(
            assumption,
            Assumption::Listed { table: of, set: named, held: false, .. }
                if *of == table && named == set
        )
    });
    if holds.is_none() && !unheld {
        return trail;
    }
    let write = Write {
        table,
        set: set.to_owned(),
        holds,
        after: trail.assumed.len(),
    };
    Trail {
        written: trail.written.iter().cloned().chain([write]).collect(),
        ..trail
    }
}

/// Whether the set `set` of table `table` holds the packet's value of
/// `field` as far as `trail` knows: held where a rule on the way put it
/// there; else as the path last assumed, but where it assumed the set did
/// not hold it and a rule wrote the set since; none where it knows nothing.
fn listed(trail: &Trail, (table, set): (usize, &str), field: Field) -> Option<bool> {
    let writes = || {
        trail
            .written
            .iter()
            .filter(move |write| write.table == table && write.set == set)
    };
    if writes().any(|write| write.holds == Some(field)) {
        return Some(true);
    }
    let since = writes().map(|write| write.after).max();
    trail
        .assumed
        .iter()
        .enumerate()
        .rev()
        .find_map(|(at, assumption)| match assumption {
            Assumption::Listed {
                table: of,
                set: named,
                field: about,
                held,
            } if *of == table && named == set && *about == field => {
                Some((*held || since.is_none_or(|write| at >= write)).then_some(*held))
            }
            _ => None,
        })
        .flatten()
}

/// `question` answered `answer`.
fn answered(question: &Assumption, answer: bool) -> Assumption {
    match question {
        Assumption::Listed {
            table,
            set,
            field,
            held,
        } => Assumption::Listed {
            table: *table,
            set: set.clone(),
            field: *field,
            // `held` says which answer makes the test hold.
            held: *held == answer,
        },
        Assumption::Loaded { line, .. } => Assumption::Loaded {
            line: *line,
            matched: answer,
        },
        Assumption::Carried { line, .. } => Assumption::Carried {
            line: *line,
            matched: answer,
        },
        Assumption::Expiring { line, .. } => Assumption::Expiring {
            line: *line,
            matched: answer,
        },
        Assumption::Marked { bit, set } => Assumption::Marked {
            bit: *bit,
            // `set` says which answer makes the test hold.
            set: *set == answer,
        },
    }
}

/// A path at a verdict that takes the packets of `taking` alone: those meet
/// `fate`, into `outcomes`, and the rest go on to the next rule, into
/// `next`.
fn taken(
    (class, trail): (&Class, Trail),
    taking: &Class,
    fate: Fate,
    (next, outcomes): (&mut Vec<Path>, &mut Vec<Outcome>),
) -> Result<(), Inconsistent> {
    next.extend(
        class
            .without(taking)?
            .into_iter()
            .map(|rest| (rest, trail.clone())),
    );
    outcomes.extend(class.and(taking)?.map(|both| Outcome {
        class: both,
        fate,
        trail,
    }));
    Ok(())
}

/// What a path assumed, and `more` after it: made anew, as the paths split
/// from it share what it assumed before.
fn with(assumed: &Rc<[Assumption]>, more: Assumption) -> Rc<[Assumption]> {
    assumed.iter().cloned().chain([more]).collect()
}

/// Whether a rule changes nothing whatever it matches: no verdict and no
/// statement that changes the packet -- a counter, a log line, a set
/// written (which a later rule may ask: [`Evaluation::writes_looked_up`]).
fn is_inert(rule: &Rule) -> bool {
    rule.terms.iter().all(|term| match term {
        Term::Match(_) => true,
        Term::Statement(statement) => matches!(
            statement,
            Statement::Counter
                | Statement::Log
                | Statement::Timeout(_)
                | Statement::ClampSegment
                | Statement::Masquerade
        ),
        Term::Verdict(_) => false,
    })
}

/// A drop the evaluation would not follow, as refused: it runs a
/// translation chain for every packet where the kernel runs it for a
/// connection's first alone.
const DROP_UNFOLLOWED: &str = "a drop in a chain of type nat";

/// A drop policy there, as refused.
const DROP_POLICY_UNFOLLOWED: &str = "a drop policy in a chain of type nat";

/// Whether a chain hung at `base` may drop what it meets: every chain the
/// evaluation follows each packet through, on every hook -- what arrives,
/// what crosses and what the machine sends -- but one of type `nat`.
fn may_drop(base: Base) -> bool {
    base.kind != ChainKind::Nat
}

/// One term checked against `table`, whose output hook's rules write the
/// sets `written_sending`, and where its chain hangs, `base` ([`staged`]):
/// the sets and limits it names declared, a set looked up on the output or
/// the postrouting hook none of the output hook's rules writes, a source's
/// kind the evaluation models. A set the rules on an arriving packet's way
/// write is asked as one filled at run time, what the packet's own way
/// wrote known ([`written`]).
fn checked_term(
    table: &Table,
    written_sending: &BTreeSet<&str>,
    line: usize,
    term: &Term,
    base: Option<Base>,
) -> Result<(), Unmodelled> {
    let construct = |what: &str| Unmodelled::Construct {
        line,
        what: what.to_owned(),
    };
    staged(line, term, base)?;
    let declared_set = |name: &String| {
        table
            .sets
            .iter()
            .find(|set| &set.name == name)
            .ok_or_else(|| Unmodelled::Undeclared {
                line,
                what: "set",
                name: name.clone(),
            })
    };
    match term {
        Term::Match(Match::Member { field, set, .. }) => {
            let declared = declared_set(set)?;
            let fits = matches!(
                (declared.key, field),
                (Key::Ipv4, Field::Ipv4Source | Field::Ipv4Destination)
                    | (Key::Ipv6, Field::Ipv6Source | Field::Ipv6Destination)
                    | (
                        Key::Interface,
                        Field::InputInterface | Field::OutputInterface
                    )
            );
            if !fits {
                return Err(construct("a set asked about a field its elements are not"));
            }
            // An arriving packet's path never meets the output hook, and
            // what the machine sends meets no chain but the output and
            // postrouting hooks': a lookup on the output hook, of what the
            // input chain learnt, is asked of a set no rule on its way
            // writes -- unless a rule of the output hook writes it, or, on
            // the postrouting hook, which what the machine sends meets
            // after the output hook, a rule of that. One on an arriving
            // packet's way is asked as a set filled at run time, what the
            // packet's own way wrote known ([`written`]): of what the output
            // chain learnt, which that way never meets, and of what a rule
            // of a hook it meets writes alike.
            let set = set.as_str();
            let refusal = match base.map(|base| base.hook) {
                Some(Hook::Output) => written_sending.contains(set).then_some(
                    "a set looked up on the output hook that a rule of the output hook writes",
                ),
                Some(Hook::Postrouting) if written_sending.contains(set) => Some(
                    "a set looked up on the postrouting hook that a rule of the output hook writes",
                ),
                _ => None,
            };
            if let Some(what) = refusal {
                return Err(construct(what));
            }
        }
        Term::Match(Match::Update { set, .. }) => {
            declared_set(set)?;
        }
        Term::Match(Match::NamedLimit(name)) => {
            if !table.limits.iter().any(|limit| &limit.name == name) {
                return Err(Unmodelled::Undeclared {
                    line,
                    what: "limit",
                    name: name.clone(),
                });
            }
        }
        Term::Match(Match::Source { kinds, .. })
            if kinds.iter().any(|kind| *kind != AddressKind::Local) =>
        {
            return Err(construct("a source's kind other than local"));
        }
        _ => {}
    }
    Ok(())
}

/// `table` with `text` read into it, the file of
/// [`Included::Redefinitions`] at `path`: refused where it holds more than
/// limits and redefinitions of the table's variables to them, each to a
/// limit of the kind of the one the variable named.
fn redefined(text: &str, path: &str, table: &mut Table) -> Result<(), Unmodelled> {
    let mut read = table.clone();
    rules::declarations(text, &mut read).map_err(|source| Unmodelled::Included {
        path: path.to_owned(),
        source,
    })?;
    let refused = |what: String| Unmodelled::Redefinition {
        path: path.to_owned(),
        what,
    };
    if read.sets != table.sets
        || read.counters != table.counters
        || read.timeouts != table.timeouts
        || read.includes != table.includes
        || read.chains != table.chains
    {
        return Err(refused("a set, a counter or a timeout".to_owned()));
    }
    let kind = |of: &Table, name: &str| {
        of.limits
            .iter()
            .find(|limit| limit.name == name)
            .map(|limit| limit.over)
    };
    let mut named = BTreeSet::new();
    for (variable, limit) in &read.variables {
        let Some(before) = table.variables.get(variable) else {
            return Err(refused(format!(
                "the variable {variable}, which the table does not define"
            )));
        };
        if before == limit {
            continue;
        }
        let Some(over) = kind(&read, limit) else {
            return Err(refused(format!(
                "${variable} redefined to {limit}, a limit the table does not declare"
            )));
        };
        if kind(table, before) != Some(over) {
            return Err(refused(format!(
                "${variable} redefined to {limit}, a limit of another kind than {before}"
            )));
        }
        named.insert(limit.as_str());
    }
    if let Some(limit) = read
        .limits
        .iter()
        .find(|limit| !table.limits.contains(limit) && !named.contains(limit.name.as_str()))
    {
        return Err(refused(format!(
            "the limit {}, which no redefinition names",
            limit.name
        )));
    }
    *table = read;
    Ok(())
}

/// `table`'s limits a variable names, `limit name $x`, as the limit the
/// variable names once the table and every file it includes are read: the
/// reader refuses a variable or an include after a chain, so that the last
/// value is the one nftables binds each rule's reference to.
fn resolved(table: &mut Table) -> Result<(), Unmodelled> {
    let variables = table.variables.clone();
    for rule in table
        .chains
        .iter_mut()
        .flat_map(|chain| chain.rules.iter_mut())
    {
        let line = rule.line;
        for term in &mut rule.terms {
            if let Term::Match(Match::LimitOf(variable)) = term {
                let name =
                    variables
                        .get(variable.as_str())
                        .ok_or_else(|| Unmodelled::Undeclared {
                            line,
                            what: "variable",
                            name: variable.clone(),
                        })?;
                *term = Term::Match(Match::NamedLimit(name.clone()));
            }
        }
    }
    Ok(())
}

/// Whether a rule reads the window after a rule writes it on the way of what
/// the machine sends -- the output hook's chains, in the order of their
/// priorities, then the postrouting hook's -- and where: the line of the
/// read that comes first in the ruleset's text, and of a write before it.
/// The evaluation follows what arrives; what the machine sends it never
/// runs through a chain, so a write there decides nothing it follows, and
/// a later read of the window would decide by a value it never sees.
/// Chains of one hook and priority are taken in either order, as the
/// kernel's is the order they were added in. A read that no packet the
/// write changed can reach is none: one whose rule, before it, tests a
/// field nothing changes on the way for values none of which the writing
/// rule's own test of that field, before the write, lets through ([`apart`])
/// -- the firewall's answers of two ports, each its own rule.
fn own_way_write_read(tables: &[Table]) -> Option<(usize, usize)> {
    // Each term's place on the way -- the hook and the priority, the chain,
    // the rule and the term within it -- and the terms before it.
    type Place<'r> = ((u8, i32), (usize, usize), (usize, usize), &'r Rule);
    let mut writes: Vec<Place<'_>> = Vec::new();
    let mut reads: Vec<Place<'_>> = Vec::new();
    // Whether a translation may change an address or a port between two
    // chains: once a chain of type `nat` is there, on any hook, the kernel
    // translates a connection's packets at its own places on every hook,
    // whatever the chain's priority.
    let translating = tables
        .iter()
        .flat_map(|table| &table.chains)
        .any(|chain| chain.base.is_some_and(|base| base.kind == ChainKind::Nat));
    for (table, declared) in tables.iter().enumerate() {
        for (index, chain) in declared.chains.iter().enumerate() {
            let rank = match chain.base.map(|base| (base.hook, base.priority)) {
                Some((Hook::Output, priority)) => (0, priority),
                Some((Hook::Postrouting, priority)) => (1, priority),
                _ => continue,
            };
            for (number, rule) in chain.rules.iter().enumerate() {
                for (at, term) in rule.terms.iter().enumerate() {
                    let place = (rank, (table, index), (number, at), rule);
                    if matches!(term, Term::Statement(Statement::Window(_))) {
                        writes.push(place);
                    } else if reads_the_window(term) {
                        reads.push(place);
                    }
                }
            }
        }
    }
    reads.iter().find_map(|(rank, chain, (number, at), rule)| {
        writes
            .iter()
            .find(|(written, by, (writer, write), writing)| {
                let (later, translated) = if by == chain {
                    ((writer, write) < (number, at), false)
                } else {
                    (written <= rank, translating)
                };
                later && !apart(&writing.terms[..*write], &rule.terms[..*at], translated)
            })
            .map(|(.., writing)| (rule.line, writing.line))
    })
}

/// Whether no packet that passed the tests `passed` can pass the tests
/// `asked` further on its way out: both test one field for values, no
/// value is in both, and the field is one nothing changes between them --
/// the family, the protocol and the ICMP type, and the addresses and ports
/// where no translation is on the way between (`translated` says one may
/// be: the two are in two chains, and a chain of type `nat` is anywhere);
/// never the window, which a rule writes, the IPv6 hop limit, which one
/// may too, an interface, which a new route may change, a connection's
/// field, which the tracker may, or a socket's user, which only a packet of
/// a local socket has.
fn apart(passed: &[Term], asked: &[Term], translated: bool) -> bool {
    let steady = |field: Field| match field {
        Field::Family | Field::Protocol | Field::IcmpType | Field::Icmpv6Type => true,
        Field::Ipv4Source
        | Field::Ipv4Destination
        | Field::Ipv6Source
        | Field::Ipv6Destination
        | Field::TcpSourcePort
        | Field::TcpDestinationPort
        | Field::UdpSourcePort
        | Field::UdpDestinationPort
        | Field::TransportDestinationPort => !translated,
        Field::InputInterface
        | Field::OutputInterface
        | Field::HardwareSource
        | Field::TcpWindow
        | Field::Ipv6HopLimit
        | Field::ConnectionState
        | Field::ConnectionDirection
        | Field::OriginalDestinationPort
        // A socket's user: an arriving packet may take its socket on the
        // way (the kernel's early demultiplexing), so the evaluation leaves
        // it open; and it is compared by name, never by the intervals
        // asked below.
        | Field::SocketUser => false,
    };
    let tested = |terms: &[Term]| -> Vec<(Field, Vec<Interval>)> {
        terms
            .iter()
            .filter_map(|term| match term {
                Term::Match(Match::Field {
                    field,
                    negated: false,
                    values: Values::Intervals(intervals),
                }) if steady(*field) => Some((*field, intervals.clone())),
                _ => None,
            })
            .collect()
    };
    let asked = tested(asked);
    tested(passed).iter().any(|(field, passed)| {
        asked.iter().any(|(other, asked)| {
            other == field
                && passed.iter().all(|one| {
                    asked
                        .iter()
                        .all(|two| one.last < two.first || two.last < one.first)
                })
        })
    })
}

/// Whether `term` reads the window a TCP segment announces: by its name,
/// or by the bits of the transport header it lies in, 112 to 127.
fn reads_the_window(term: &Term) -> bool {
    term_fields(term).contains(&Field::TcpWindow)
        || matches!(
            term,
            Term::Match(Match::Carried { offset, length, .. })
                if *offset < 128 && offset.saturating_add(*length) > 112
        )
}

/// The fields `term` reads.
fn term_fields(term: &Term) -> &[Field] {
    match term {
        Term::Match(
            Match::Field { field, .. }
            | Match::Update { key: field, .. }
            | Match::Member { field, .. },
        ) => std::slice::from_ref(field),
        Term::Match(Match::Concatenation { fields, .. }) => fields,
        _ => &[],
    }
}

/// Whether `term` may stand in a chain hung at `base`, and why not: what it
/// reads there to read -- a connection's field only after the connection
/// tracker, on the prerouting hook as on the output hook -- its mark and
/// its time left among them --, a fragment's
/// offset only before the kernel reassembles fragments and a transport
/// header only after, the outgoing interface only after the routing
/// decision, the routing table asked of the interface a packet came in on
/// or of the way back to its source only where a packet comes in -- and
/// writes a transport header only after the reassembly too, `notrack`
/// only before the tracker, a drop only where the evaluation follows
/// every packet, the SYN proxy only on the input hook, and a reset only on
/// the input, forward and output hooks.
fn staged(line: usize, term: &Term, base: Option<Base>) -> Result<(), Unmodelled> {
    let refused = |what: &str| {
        Err(Unmodelled::Construct {
            line,
            what: what.to_owned(),
        })
    };
    let prerouting_below = |priority: i32| {
        base.is_some_and(|base| base.hook == Hook::Prerouting && base.priority < priority)
    };
    // The tracker hangs at the same priority on the output hook, for what
    // the machine sends.
    let before_the_tracker = prerouting_below(TRACKER)
        || base.is_some_and(|base| base.hook == Hook::Output && base.priority < TRACKER);
    let leaving = base.is_some_and(|base| matches!(base.hook, Hook::Output | Hook::Postrouting));
    let fields = term_fields(term);
    let reads_the_transport = fields.iter().any(|field| reads_the_transport(*field))
        || matches!(
            term,
            Term::Match(Match::Flags { .. }) | Term::Verdict(Verdict::Synproxy)
        );
    let reads_the_tracker = matches!(
        term,
        Term::Match(Match::ConnectionMark { .. } | Match::Expiration { .. })
            | Term::Statement(Statement::ConnectionMark(_))
    );
    if before_the_tracker
        && (reads_the_tracker || fields.iter().any(|field| reads_the_connection(*field)))
    {
        return refused("a connection's field read before the connection tracker");
    }
    // At the reassembly's own priority, the order is the kernel's to choose:
    // a chain there may see fragments, and may see them reassembled.
    if prerouting_below(REASSEMBLY + 1) && reads_the_transport {
        return refused("a transport header read before the kernel reassembles fragments");
    }
    if prerouting_below(REASSEMBLY + 1) && matches!(term, Term::Statement(Statement::Window(_))) {
        return refused("a transport header written before the kernel reassembles fragments");
    }
    if base.is_some_and(|base| base.hook == Hook::Prerouting)
        && fields.contains(&Field::OutputInterface)
    {
        return refused("the outgoing interface read before the routing decision");
    }
    match term {
        Term::Match(Match::Fragment) if !prerouting_below(REASSEMBLY) => {
            refused("a fragment's offset read where the kernel has reassembled fragments")
        }
        Term::Match(Match::Ipv6Fragment) if !prerouting_below(REASSEMBLY) => {
            refused("a fragment header looked for where the kernel has reassembled fragments")
        }
        Term::Statement(Statement::Notrack) if !before_the_tracker => {
            refused("`notrack` after the connection tracker")
        }
        // The kernel loads neither on a hook a packet leaves by.
        Term::Match(
            Match::Destination {
                per_interface: true,
                ..
            }
            | Match::ReversePathMissing { .. },
        ) if leaving => refused(
            "the routing table asked of the interface a packet came in on, on a hook it leaves by",
        ),
        Term::Verdict(Verdict::Drop) if base.is_some_and(|base| !may_drop(base)) => {
            refused(DROP_UNFOLLOWED)
        }
        // The kernel runs such a chain for a connection's first packet
        // alone, at its own hook's priority; the evaluation for every one.
        Term::Statement(Statement::Window(_))
            if base.is_some_and(|base| base.kind == ChainKind::Nat) =>
        {
            refused("a window written in a chain of type nat")
        }
        Term::Verdict(Verdict::Synproxy)
            if base
                .is_none_or(|base| base.hook != Hook::Input || base.kind != ChainKind::Filter) =>
        {
            refused("the SYN proxy outside a filter chain of the input hook")
        }
        // A reset is followed on the input, forward and output hooks, after
        // the routing decision, where the evaluation knows its way; neither
        // where the kernel would route the reset before it, nor in a chain
        // the kernel runs for a connection's first packet alone.
        Term::Verdict(Verdict::Reset)
            if base.is_none_or(|base| {
                !may_drop(base) || !matches!(base.hook, Hook::Input | Hook::Forward | Hook::Output)
            }) =>
        {
            refused(
                "a reset outside the input, forward and output hooks, or in a chain of type nat",
            )
        }
        Term::Verdict(Verdict::Redirect)
            if base.is_none_or(|base| {
                base.hook != Hook::Prerouting || base.kind != ChainKind::Nat
            }) =>
        {
            refused("a redirect outside a chain of type nat on the prerouting hook")
        }
        _ => Ok(()),
    }
}

/// Whether `field` is in a packet's transport header, which a fragment
/// after the first does not carry.
fn reads_the_transport(field: Field) -> bool {
    matches!(
        field,
        Field::TcpSourcePort
            | Field::TcpDestinationPort
            | Field::TcpWindow
            | Field::UdpSourcePort
            | Field::UdpDestinationPort
            | Field::TransportDestinationPort
            | Field::IcmpType
            | Field::Icmpv6Type
    )
}

/// Whether `field` is one of a packet's connection, which the tracker
/// gives it.
fn reads_the_connection(field: Field) -> bool {
    matches!(
        field,
        Field::ConnectionState | Field::ConnectionDirection | Field::OriginalDestinationPort
    )
}

/// The dimension `field` is read on, and what reading it implies of other
/// dimensions: an IPv4 address of the family, a TCP port of the protocol.
fn dimension_of(field: Field) -> (Dimension, Vec<(Dimension, Vec<Interval>)>) {
    let family = |family: u128| (Dimension::Family, vec![Interval::of(family)]);
    let protocol = |protocol: u128| (Dimension::Protocol, vec![Interval::of(protocol)]);
    match field {
        Field::InputInterface => (Dimension::InputInterface, Vec::new()),
        Field::OutputInterface => (Dimension::OutputInterface, Vec::new()),
        Field::Family => (Dimension::Family, Vec::new()),
        Field::Protocol => (Dimension::Protocol, Vec::new()),
        Field::Ipv4Source => (Dimension::Ipv4Source, vec![family(families::IPV4)]),
        Field::Ipv4Destination => (Dimension::Ipv4Destination, vec![family(families::IPV4)]),
        Field::Ipv6Source => (Dimension::Ipv6Source, vec![family(families::IPV6)]),
        Field::Ipv6Destination => (Dimension::Ipv6Destination, vec![family(families::IPV6)]),
        Field::Ipv6HopLimit => (Dimension::HopLimit, vec![family(families::IPV6)]),
        // Read as a key alone, never compared: the reader refuses it there.
        Field::HardwareSource => (Dimension::Ipv4Source, Vec::new()),
        Field::TcpSourcePort => (Dimension::SourcePort, vec![protocol(protocols::TCP)]),
        Field::TcpDestinationPort => (Dimension::DestinationPort, vec![protocol(protocols::TCP)]),
        Field::TcpWindow => (Dimension::Window, vec![protocol(protocols::TCP)]),
        Field::UdpSourcePort => (Dimension::SourcePort, vec![protocol(protocols::UDP)]),
        Field::UdpDestinationPort => (Dimension::DestinationPort, vec![protocol(protocols::UDP)]),
        Field::TransportDestinationPort => (Dimension::DestinationPort, Vec::new()),
        Field::IcmpType => (
            Dimension::IcmpType,
            vec![family(families::IPV4), protocol(protocols::ICMP)],
        ),
        Field::Icmpv6Type => (
            Dimension::IcmpType,
            vec![family(families::IPV6), protocol(protocols::ICMPV6)],
        ),
        Field::ConnectionState => (Dimension::State, Vec::new()),
        Field::ConnectionDirection => (Dimension::Direction, Vec::new()),
        Field::OriginalDestinationPort => (Dimension::OriginalDestinationPort, Vec::new()),
        // A socket a process opened: of none, the kernel ends the rule.
        Field::SocketUser => (
            Dimension::SocketUser,
            vec![(
                Dimension::SocketUser,
                vec![Interval {
                    first: NO_SOCKET as u128 + 1,
                    last: u128::MAX,
                }],
            )],
        ),
    }
}
