// SPDX-License-Identifier: Apache-2.0

//! The proofs of the firewall's ruleset one command makes, each kept with
//! the whole of what it was made of (the coordinator's ruling
//! D-20261230-0330): what the engine hands every module it asks within the
//! command ([`crate::module::Asking`]), so that a machine asked as its
//! project assembles it and again as a command binds it is proved once
//! wherever its ruleset, what it includes, its intent and its questions
//! are the same.
//!
//! [`atomos_ruleset::proof::prove`] is a pure function of the four -- the
//! crate reads no file, clock or environment -- so that a kept answer is
//! the answer, its refusal as much as its proof, word for word, and the
//! firewall's own checks around it are made at every asking all the same.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use atomos_ruleset::evaluation::Included;
use atomos_ruleset::proof::{Error, Intent, Proven, prove};
use atomos_ruleset::reach::Question;
use atomos_ruleset::rules::Ruleset;

/// What a file the ruleset includes holds ([`Included`]), kept beyond the
/// text it was read from.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Held {
    /// Declarations of the table that includes it, its text.
    Declarations(String),
    /// Limits, and redefinitions of the table's variables to them, its
    /// text: the file a program writes at start.
    Redefinitions(String),
    /// Elements of the named sets of the table, which it fills at run time.
    Elements(Vec<String>),
}

impl Held {
    /// `included`, kept.
    fn of(included: &Included<'_>) -> Self {
        match included {
            Included::Declarations(text) => Self::Declarations((*text).to_owned()),
            Included::Redefinitions(text) => Self::Redefinitions((*text).to_owned()),
            Included::Elements(elements) => Self::Elements(elements.clone()),
        }
    }

    /// Whether this holds what `included` holds.
    fn holds(&self, included: &Included<'_>) -> bool {
        match (self, included) {
            (Self::Declarations(kept), Included::Declarations(text))
            | (Self::Redefinitions(kept), Included::Redefinitions(text)) => kept == text,
            (Self::Elements(kept), Included::Elements(elements)) => kept == elements,
            (Self::Declarations(_) | Self::Redefinitions(_) | Self::Elements(_), _) => false,
        }
    }
}

/// What one proof was made of, whole: the four arguments of [`prove`].
#[derive(Debug)]
struct Key {
    /// The ruleset.
    ruleset: Ruleset,
    /// What it includes, each file by its path.
    included: Vec<(String, Held)>,
    /// The intent.
    intent: Intent,
    /// The questions of who reaches what.
    questions: Vec<Question>,
}

impl Key {
    /// The four arguments, kept.
    fn of(
        ruleset: &Ruleset,
        included: &[(&str, Included<'_>)],
        intent: &Intent,
        questions: &[Question],
    ) -> Self {
        Self {
            ruleset: ruleset.clone(),
            included: included
                .iter()
                .map(|(path, held)| ((*path).to_owned(), Held::of(held)))
                .collect(),
            intent: intent.clone(),
            questions: questions.to_vec(),
        }
    }

    /// Whether this is the key of a proof of `ruleset`, with `included`,
    /// against `intent`, answering `questions`: every one of the four
    /// equal.
    fn same(&self, (ruleset, included, intent, questions): Asked<'_, '_>) -> bool {
        self.intent == *intent
            && self.questions == questions
            && self.included.len() == included.len()
            && self
                .included
                .iter()
                .zip(included)
                .all(|((kept, held), (path, included))| kept == path && held.holds(included))
            && self.ruleset == *ruleset
    }
}

/// The four arguments of one asking of a proof, as [`prove`] takes them.
type Asked<'a, 't> = (
    &'a Ruleset,
    &'a [(&'a str, Included<'t>)],
    &'a Intent,
    &'a [Question],
);

/// A proof, made once: kept beside its key before it is made, so that
/// another thread asking of the same key waits for it instead of making it
/// again.
type Proof = Arc<OnceLock<Result<Proven, Error>>>;

/// Every proof one command makes, each kept with the whole of what it was
/// made of -- the ruleset, what it includes, the intent and the questions
/// -- and made again only where one of the four differs (the
/// coordinator's ruling D-20261230-0330): [`prove`] is a pure function of
/// them, reading no file, clock or environment, so that a kept answer is
/// the answer, its refusal as much as its proof, word for word.
///
/// One command's: its owner makes it when the command begins and lets it go
/// when it ends, and hands it to every asking of the command, never
/// keeping it in a static or across commands.
#[derive(Debug, Default)]
pub struct Kept {
    /// Every key asked, in the order first asked, with its proof.
    proofs: Mutex<Vec<(Key, Proof)>>,
    /// How many proofs it made, on whichever thread of the command.
    made: AtomicU64,
}

impl Kept {
    /// Nothing proved yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            proofs: Mutex::new(Vec::new()),
            made: AtomicU64::new(0),
        }
    }

    /// [`prove`] of the four, as this command proved them before, or
    /// proved now and kept where it has not.
    ///
    /// # Errors
    ///
    /// As [`prove`].
    pub fn prove(
        &self,
        ruleset: &Ruleset,
        included: &[(&str, Included<'_>)],
        intent: &Intent,
        questions: &[Question],
    ) -> Result<Proven, Error> {
        self.kept_or_proved((ruleset, included, intent, questions), Key::same)
    }

    /// The proof of `asked`, kept under the first key `same` finds it
    /// under, or proved now and kept under its own.
    fn kept_or_proved(
        &self,
        asked: Asked<'_, '_>,
        same: impl Fn(&Key, Asked<'_, '_>) -> bool,
    ) -> Result<Proven, Error> {
        let proof = {
            let mut proofs = self.proofs.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((_, proof)) = proofs.iter().find(|(key, _)| same(key, asked)) {
                Arc::clone(proof)
            } else {
                let (ruleset, included, intent, questions) = asked;
                let proof = Proof::default();
                proofs.push((
                    Key::of(ruleset, included, intent, questions),
                    Arc::clone(&proof),
                ));
                proof
            }
        };
        let (ruleset, included, intent, questions) = asked;
        proof
            .get_or_init(|| {
                // Ordering: Relaxed -- a count that is a statistic: the read-modify-write loses
                // none, only its value is read, and the proof is published by the `OnceLock`,
                // never through it.
                self.made.fetch_add(1, Ordering::Relaxed);
                prove(ruleset, included, intent, questions)
            })
            .clone()
    }

    /// How many proofs this command has made, every one computed and none
    /// of those handed back kept: what a command's proofs are counted by,
    /// beside the modules it asks, whichever thread of it made them.
    #[must_use]
    pub fn made(&self) -> u64 {
        // Ordering: Relaxed -- the statistic's own value alone is read: a reader that counts
        // another thread's proofs has joined that thread, which orders them before it.
        self.made.load(Ordering::Relaxed)
    }

    /// How many keys this command has asked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.proofs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Whether this command has proved nothing yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use atomos_ruleset::evaluation::Included;
    use atomos_ruleset::proof::{Carried, Crossing, Error, Intent, Ipv6, Proven, WayIn, prove};
    use atomos_ruleset::reach::{Carrying, Question, Toward};
    use atomos_ruleset::rules::{self, Interval, Ruleset, protocols};

    use super::{Asked, Held, Kept, Key};

    /// A router's table: the feeds' set declared where `blocked` says --
    /// in its text, or in the file it includes -- the administrators' way
    /// in exempt from it where `exempt`, private's crossing to uplink, and
    /// IPv6 dropped at every link, as the plan lets it on nowhere.
    fn router(blocked: &str, exempt: bool) -> Ruleset {
        let screen = if exempt {
            "iifname . meta l4proto . th dport != { \"private\" . tcp . 22 } "
        } else {
            ""
        };
        let text = format!(
            "flush ruleset\ntable inet atomos {{\n\t{blocked}\n\
             \tchain input {{\n\
             \t\ttype filter hook input priority filter; policy drop;\n\
             \t\tiif \"lo\" accept\n\
             \t\tct state established,related accept\n\
             \t\tct state invalid drop\n\
             \t\tct state {{ new, untracked }} {screen}ip saddr @blocked drop\n\
             \t\tiifname \"private\" tcp dport 22 accept # ssh\n\
             \t}}\n\
             \tchain forward {{\n\
             \t\ttype filter hook forward priority filter; policy drop;\n\
             \t\tct state established,related accept\n\
             \t\tct state invalid drop\n\
             \t\tiifname \"private\" oifname \"uplink\" accept\n\
             \t}}\n\
             \tset ipv6.links {{\n\
             \t\ttype ifname\n\
             \t\tflags constant\n\
             \t}}\n\
             \tchain boundary {{\n\
             \t\ttype filter hook prerouting priority -500; policy accept;\n\
             \t\tmeta nfproto ipv6 iifname != @ipv6.links counter drop\n\
             \t}}\n\
             }}\n"
        );
        rules::read(&text).unwrap_or_else(|error| panic!("{}\n{text}", atomos_error::said(&error)))
    }

    /// The set of the feeds, declared.
    const BLOCKED: &str = "set blocked { type ipv4_addr; flags interval; }";

    /// Where the feeds' set is declared, included.
    const DECLARATIONS: &str = "/declarations";

    /// The plan: private, uplink and guests, private's crossing to uplink
    /// where `crossing`, and ssh on private.
    fn intent(crossing: bool) -> Intent {
        Intent {
            interfaces: vec![
                "private".to_owned(),
                "uplink".to_owned(),
                "guests".to_owned(),
            ],
            crossings: if crossing {
                vec![Crossing {
                    from: "private".to_owned(),
                    to: "uplink".to_owned(),
                    carried: Carried::Everything,
                    sources: None,
                    destinations: None,
                    withheld: Vec::new(),
                    because: "the route from private to uplink".to_owned(),
                }]
            } else {
                Vec::new()
            },
            ways_in: vec![WayIn {
                interface: "private".to_owned(),
                protocol: protocols::TCP,
                port: 22,
                sources: vec![Interval {
                    first: 0xc0a8_0a00,
                    last: 0xc0a8_0aff,
                }],
                destination: Some(Interval::of(0xc0a8_0a01)),
                answered_by: Some("root".to_owned()),
                because: "ssh on private".to_owned(),
            }],
            ipv6: Ipv6 {
                links: Some("ipv6.links".to_owned()),
                ..Ipv6::default()
            },
        }
    }

    /// Whether ssh from private reaches the machine.
    fn ssh() -> Question {
        Question {
            arriving_on: vec!["private".to_owned()],
            toward: Toward::Machine {
                address: None,
                elsewhere: false,
            },
            sources: vec![Interval {
                first: 0xc0a8_0a00,
                last: 0xc0a8_0aff,
            }],
            carrying: Carrying::Tcp(22),
        }
    }

    /// The four arguments of a proof, owned.
    struct Arguments {
        ruleset: Ruleset,
        included: Vec<(&'static str, Included<'static>)>,
        intent: Intent,
        questions: Vec<Question>,
    }

    impl Arguments {
        /// The router as written, its feeds' set declared in its text,
        /// proved against its plan, asked nothing.
        fn written() -> Self {
            Self {
                ruleset: router(BLOCKED, true),
                included: Vec::new(),
                intent: intent(true),
                questions: Vec::new(),
            }
        }

        /// As a proof takes them.
        fn asked(&self) -> Asked<'_, 'static> {
            (&self.ruleset, &self.included, &self.intent, &self.questions)
        }

        /// What [`prove`] says of them, made anew: the oracle.
        fn proved(&self) -> Result<Proven, Error> {
            prove(&self.ruleset, &self.included, &self.intent, &self.questions)
        }
    }

    /// For each of the four arguments, two askings that differ in it alone
    /// and whose proofs differ: its name, the first, the second.
    fn pairs() -> Vec<(&'static str, Arguments, Arguments)> {
        let included = |declared: &'static str| Arguments {
            ruleset: router(&format!("include \"{DECLARATIONS}\""), true),
            included: vec![(DECLARATIONS, Included::Declarations(declared))],
            ..Arguments::written()
        };
        vec![
            (
                "the ruleset",
                Arguments::written(),
                Arguments {
                    ruleset: router(BLOCKED, false),
                    ..Arguments::written()
                },
            ),
            ("the includes", included(BLOCKED), included("")),
            (
                "the intent",
                Arguments::written(),
                Arguments {
                    intent: intent(false),
                    ..Arguments::written()
                },
            ),
            (
                "the questions",
                Arguments::written(),
                Arguments {
                    questions: vec![ssh()],
                    ..Arguments::written()
                },
            ),
        ]
    }

    /// A key that leaves the argument `left` out, and compares the rest.
    fn leaving_out(left: &'static str) -> impl Fn(&Key, Asked<'_, '_>) -> bool {
        move |key, (ruleset, included, intent, questions)| {
            let whole = Key::of(ruleset, included, intent, questions);
            (left == "the ruleset" || key.ruleset == whole.ruleset)
                && (left == "the includes" || key.included == whole.included)
                && (left == "the intent" || key.intent == whole.intent)
                && (left == "the questions" || key.questions == whole.questions)
        }
    }

    /// Verifies: REQ-BUILD-774. Technique: partition, differential -- the
    /// same four arguments asked again, and each pair differing in one
    /// argument alone. Oracle: reference -- [`prove`] made anew, and the
    /// proofs this thread counted; the coordinator's ruling
    /// D-20261230-0330.
    ///
    /// Within one command a proof is made once for each key of its four
    /// arguments and kept, its refusal as its proof.
    #[test]
    fn a_proof_is_kept_for_its_whole_key_and_made_again_where_one_argument_differs() {
        for (argument, first, second) in pairs() {
            assert_ne!(
                first.proved(),
                second.proved(),
                "{argument}: the pair differs in its proofs"
            );
            let kept = Kept::new();
            for _ in 0..2 {
                assert_eq!(
                    kept.prove(
                        &first.ruleset,
                        &first.included,
                        &first.intent,
                        &first.questions
                    ),
                    first.proved()
                );
            }
            assert_eq!(kept.made(), 1, "{argument}: proved once, then kept");
            // Made again, and kept: a refusal as much as a proof.
            for _ in 0..2 {
                assert_eq!(
                    kept.prove(
                        &second.ruleset,
                        &second.included,
                        &second.intent,
                        &second.questions
                    ),
                    second.proved(),
                    "{argument}: made again"
                );
            }
            assert_eq!(kept.made(), 2, "{argument}: each key once");
            assert_eq!(kept.len(), 2, "{argument}");
            // Asked by threads of the command at once: proved once, and
            // counted by the store, not by the thread that asked.
            let shared = Kept::new();
            std::thread::scope(|scope| {
                for _ in 0..4 {
                    scope.spawn(|| {
                        shared.prove(
                            &first.ruleset,
                            &first.included,
                            &first.intent,
                            &first.questions,
                        )
                    });
                }
            });
            assert_eq!(shared.made(), 1, "{argument}: once for every thread");
        }
        assert!(Kept::new().is_empty());
    }

    /// Verifies: REQ-BUILD-774. Technique: partition, differential -- for
    /// each argument a breaker, the key that leaves it out, asked of the
    /// pair that differs in it alone. Oracle: reference -- [`prove`] made
    /// anew: the breaker's answer to the second is the first's, wrong, and
    /// the key's is its own; the coordinator's ruling D-20261230-0330.
    ///
    /// The key is the four arguments whole: one left out hands a proof of
    /// other arguments.
    #[test]
    fn a_key_that_leaves_an_argument_out_hands_a_wrong_proof() {
        for (argument, first, second) in pairs() {
            let broken = Kept::new();
            let breaker = leaving_out(argument);
            assert_eq!(
                broken.kept_or_proved(first.asked(), &breaker),
                first.proved()
            );
            let wrong = broken.kept_or_proved(second.asked(), &breaker);
            assert_ne!(wrong, second.proved(), "{argument}: the breaker is seen");
            assert_eq!(wrong, first.proved(), "{argument}");
            let whole = Kept::new();
            assert_eq!(
                whole.kept_or_proved(first.asked(), Key::same),
                first.proved()
            );
            assert_eq!(
                whole.kept_or_proved(second.asked(), Key::same),
                second.proved(),
                "{argument}"
            );
        }
    }

    /// Verifies: REQ-BUILD-774. Technique: partition -- a file the ruleset
    /// includes of each kind, kept, and asked again of the same, of another
    /// content and of another kind. Oracle: specification -- a key holds
    /// what it was made of and nothing else.
    #[test]
    fn an_included_file_is_held_by_its_kind_and_its_content() {
        let elements = Included::Elements(vec!["192.0.2.1".to_owned()]);
        let others = Included::Elements(vec!["192.0.2.2".to_owned()]);
        let declarations = Included::Declarations("set blocked { type ipv4_addr; }");
        // The start's file, and a declaration of the same text: one text,
        // two kinds the evaluation reads apart.
        let limit = "define SYN_RATE = limit rate over 100/second";
        let redefinitions = Included::Redefinitions(limit);
        let held = Held::of(&elements);
        assert!(held.holds(&elements));
        assert!(!held.holds(&others));
        assert!(!held.holds(&declarations));
        assert!(!Held::of(&declarations).holds(&elements));
        assert!(Held::of(&declarations).holds(&declarations));
        let started = Held::of(&redefinitions);
        assert!(started.holds(&redefinitions));
        assert!(!started.holds(&Included::Redefinitions("define SYN_RATE = 1")));
        assert!(!started.holds(&Included::Declarations(limit)));
        assert!(!Held::of(&Included::Declarations(limit)).holds(&redefinitions));
    }
}
