// SPDX-License-Identifier: Apache-2.0

//! The command-line standard, `docs/cli/standard.md`, held to the grammar
//! (roadmap M3.39, M3.40; the owner, Q-422 and Q-501): the closed lists the
//! book writes -- the top-level verbs, the nouns, the verbs, the objects a
//! positional names and their one ordered pair, the vocabulary every name is
//! made of, the common flags -- and the checks that walk the grammar,
//! [`super::command`], against them.
//!
//! Each [`Check`] says in its own definition which rules of the book it
//! verifies, by their stable identifiers (`CLI-<n>`), and its class (decision
//! 0279, draft, §2): positive, a property every command and argument of the
//! grammar has, or a security invariant with its reason. Its tests prove it
//! on grammars that break each rule it holds, by the departures it must find
//! there and no others, and on one grammar that keeps them all. What the
//! grammar departs from today is `ci/cli-standard-gaps.tsv`, a list that only
//! shrinks: a departure it does not list, and a row that no longer departs,
//! both fail the test that holds the two equal.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use clap::error::ErrorKind;
use clap::{Arg, ArgAction, Command};

use super::tree::{Node, nodes, takes_values};

/// A verb of the standard, and whether a command named by it changes
/// state -- the commands that must rehearse with `--dry-run` (CLI-060).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verb {
    /// The word.
    pub word: &'static str,
    /// Whether it changes state.
    pub changes: bool,
}

/// A flag of the common table (CLI-035, CLI-036): one meaning, one
/// spelling, wherever it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flag {
    /// Its long name, without the dashes.
    pub long: &'static str,
    /// Its short name, where it has one.
    pub short: Option<char>,
    /// The name of its value, where it takes one.
    pub value: Option<&'static str>,
    /// Whether it is given once, at the top, for every command.
    pub global: bool,
}

/// The verbs that stand alone below `atomos`, acting on the project or the
/// tool (CLI-002): the closed top-level list.
pub const TOP_LEVEL: &[Verb] = &[
    Verb {
        word: "init",
        changes: true,
    },
    Verb {
        word: "validate",
        changes: false,
    },
    Verb {
        word: "build",
        changes: true,
    },
    Verb {
        word: "test",
        changes: false,
    },
    Verb {
        word: "install",
        changes: true,
    },
    Verb {
        word: "publish",
        changes: true,
    },
    Verb {
        word: "approve",
        changes: true,
    },
    Verb {
        word: "scan",
        changes: false,
    },
    Verb {
        word: "doctor",
        changes: false,
    },
    Verb {
        word: "diff",
        changes: false,
    },
    Verb {
        word: "completion",
        changes: false,
    },
];

/// The nouns that group verbs below `atomos` (CLI-003): the closed list.
pub const NOUNS: &[&str] = &[
    "admin",
    "vault",
    "key",
    "lock",
    "cache",
    "installer",
    "journal",
    "dns",
    "brake",
    "backup",
    "coverage",
    "module",
    "device",
    "doc",
    "protection",
    "ledger",
    "ssh",
];

/// The verbs below a noun (CLI-010): the closed vocabulary.
pub const VERBS: &[Verb] = &[
    Verb {
        word: "list",
        changes: false,
    },
    Verb {
        word: "show",
        changes: false,
    },
    Verb {
        word: "verify",
        changes: false,
    },
    Verb {
        word: "why",
        changes: false,
    },
    Verb {
        word: "create",
        changes: true,
    },
    Verb {
        word: "delete",
        changes: true,
    },
    Verb {
        word: "set",
        changes: true,
    },
    Verb {
        word: "rename",
        changes: true,
    },
    Verb {
        word: "add",
        changes: true,
    },
    Verb {
        word: "remove",
        changes: true,
    },
    Verb {
        word: "init",
        changes: true,
    },
    Verb {
        word: "rotate",
        changes: true,
    },
    Verb {
        word: "retire",
        changes: true,
    },
    Verb {
        word: "confirm",
        changes: true,
    },
    Verb {
        word: "trust",
        changes: true,
    },
    Verb {
        word: "update",
        changes: true,
    },
    Verb {
        word: "write",
        changes: true,
    },
    Verb {
        word: "clean",
        changes: true,
    },
    Verb {
        word: "prune",
        changes: true,
    },
    Verb {
        word: "keep",
        changes: true,
    },
    Verb {
        word: "restore",
        changes: true,
    },
    Verb {
        word: "accept",
        changes: true,
    },
    Verb {
        word: "admit",
        changes: true,
    },
    Verb {
        word: "lock",
        changes: true,
    },
    Verb {
        word: "unlock",
        changes: true,
    },
    Verb {
        word: "revoke",
        changes: true,
    },
    Verb {
        word: "lift",
        changes: true,
    },
    Verb {
        word: "wipe",
        changes: true,
    },
];

/// What a positional may name: the verb's object, by the name of its kind
/// (CLI-020).
pub const OBJECTS: &[&str] = &[
    "MACHINE",
    "ENTRY",
    "NAME",
    "FROM",
    "TO",
    "DIRECTORY",
    "STATEMENT",
    "BILL",
    "IMAGE",
    "DEVICE",
    "MANIFEST",
    "SHELL",
    "KEY",
];

/// The ordered pairs a verb may take as its two positionals (CLI-021).
pub const PAIRS: &[[&str; 2]] = &[["FROM", "TO"]];

/// The whole words every name of a command and every long name of a flag
/// is made of (CLI-004), in the order of the alphabet.
pub const WORDS: &[&str] = &[
    "accept",
    "add",
    "administrator",
    "admit",
    "against",
    "another",
    "approve",
    "at",
    "backup",
    "baseline",
    "because",
    "beside",
    "bill",
    "blank",
    "brake",
    "build",
    "cache",
    "clean",
    "commits",
    "completion",
    "confirm",
    "coverage",
    "create",
    "delete",
    "device",
    "diff",
    "directory",
    "disk",
    "doctor",
    "dry",
    "expectations",
    "external",
    "feeds",
    "field",
    "file",
    "fingerprint",
    "following",
    "for",
    "fresh",
    "from",
    "generate",
    "identity",
    "image",
    "images",
    "init",
    "install",
    "installer",
    "journal",
    "keep",
    "key",
    "keys",
    "leave",
    "ledger",
    "length",
    "lift",
    "list",
    "lock",
    "locked",
    "machine",
    "mail",
    "manager",
    "manual",
    "materials",
    "memory",
    "module",
    "network",
    "of",
    "once",
    "only",
    "organisation",
    "out",
    "output",
    "parallel",
    "peer",
    "people",
    "plan",
    "planned",
    "pool",
    "port",
    "preview",
    "programs",
    "project",
    "protection",
    "prune",
    "publish",
    "quorum",
    "recipes",
    "record",
    "recovery",
    "remove",
    "rename",
    "report",
    "restore",
    "retire",
    "reveal",
    "revoke",
    "right",
    "risk",
    "role",
    "rotate",
    "run",
    "sandbox",
    "scan",
    "sector",
    "set",
    "settings",
    "sheet",
    "show",
    "sign",
    "site",
    "size",
    "subject",
    "test",
    "title",
    "trust",
    "unbroken",
    "unlock",
    "update",
    "validate",
    "vault",
    "verbose",
    "verify",
    "version",
    "why",
    "wipe",
    "write",
    "yes",
];

/// The acronyms a name may hold as words, each as the configuration and the
/// API write it (CLI-004).
pub const ACRONYMS: &[&str] = &["dns", "json", "sha256", "ssh"];

/// The abbreviations a name may hold: `admin` (CLI-003, the owner, Q-422)
/// and `doc`, the noun the owner kept for the project's document (Q-318,
/// reconciliation R-69).
pub const ABBREVIATIONS: &[&str] = &["admin", "doc"];

/// The common flags (CLI-035, CLI-036, CLI-038): each with its one
/// spelling; the short names here are the only ones.
pub const COMMON_FLAGS: &[Flag] = &[
    Flag {
        long: "verbose",
        short: Some('v'),
        value: None,
        global: true,
    },
    Flag {
        long: "yes",
        short: Some('y'),
        value: Some("NAME"),
        global: true,
    },
    Flag {
        long: "json",
        short: None,
        value: None,
        global: true,
    },
    Flag {
        long: "dry-run",
        short: Some('n'),
        value: None,
        global: false,
    },
    Flag {
        long: "project",
        short: Some('p'),
        value: Some("PATH"),
        global: false,
    },
    Flag {
        long: "machine",
        short: Some('m'),
        value: Some("NAME"),
        global: false,
    },
    Flag {
        long: "output",
        short: Some('o'),
        value: Some("PATH"),
        global: false,
    },
];

/// The name of the value that is the project, which the standard takes by
/// `-p/--project <PATH>` alone (CLI-022): the grammar's own word for it.
const PROJECT: &str = "CONFIG";

/// The words that name what is secret (CLI-030): a key is none, as a
/// public key is a flag's value by right (`admin add --key`).
const SECRETS: &[&str] = &["passphrase", "password", "secret", "token"];

/// The longest first line of a command's help (CLI-070).
const ABOUT_COLUMNS: usize = 72;

/// The class of a check (decision 0279, draft, §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// States what the thing is, as a property of every command and
    /// argument of the grammar.
    Positive,
    /// Holds a security invariant, for the reason given.
    Security(&'static str),
}

impl Class {
    /// The letter the book writes it with: `P` or `S`.
    #[must_use]
    pub const fn letter(self) -> char {
        match self {
            Self::Positive => 'P',
            Self::Security(_) => 'S',
        }
    }
}

/// One place where the grammar departs from the standard.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Departure {
    /// The rule departed from: `CLI-022`.
    pub rule: &'static str,
    /// Where: a command's words (`atomos vault set`), a flag across the
    /// tree (`--keys`), a command's flag (`atomos build --fresh`), or a
    /// command's positional (`atomos test <FILE>`).
    pub subject: String,
}

impl fmt::Display for Departure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {}", self.rule, self.subject)
    }
}

/// A grammar that breaks a check, and every departure the check must find
/// in it, in order, each as `CLI-<n> <subject>`.
#[cfg(test)]
pub type Breaker = (fn() -> Command, &'static [&'static str]);

/// One check of the grammar against the standard.
#[derive(Debug, Clone, Copy)]
pub struct Check {
    /// The rules it verifies, by their identifiers in the book: its trace
    /// (`Verifies:`, decision 0259).
    pub verifies: &'static [&'static str],
    /// Its class.
    pub class: Class,
    /// What it states of the grammar, as a sentence.
    pub statement: &'static str,
    /// Every departure it finds in a grammar.
    pub found: fn(&Command) -> Vec<Departure>,
    /// The grammars that break it, each with every departure it must find
    /// there, in order; together they break every rule it holds.
    #[cfg(test)]
    pub breakers: &'static [Breaker],
}

/// Every check of the grammar, in the order of the rules they hold.
pub const CHECKS: &[Check] = &[
    Check {
        verifies: &["CLI-001"],
        class: Class::Positive,
        statement: "a command is `atomos <verb>` or `atomos <noun> <verb>`, nothing deeper",
        found: deeper_than_two,
        #[cfg(test)]
        breakers: &[(
            tests::fixtures::three_deep,
            &["CLI-001 atomos key rotate recovery"],
        )],
    },
    Check {
        verifies: &["CLI-002", "CLI-003", "CLI-010"],
        class: Class::Positive,
        statement: "every top-level verb, noun and verb is a word of the book's closed lists",
        found: outside_the_lists,
        #[cfg(test)]
        breakers: &[(
            tests::fixtures::off_the_lists,
            &[
                "CLI-002 atomos render",
                "CLI-003 atomos settings",
                "CLI-010 atomos cache collect",
            ],
        )],
    },
    Check {
        verifies: &["CLI-004"],
        class: Class::Positive,
        statement: "every name of a command and every long name is whole words of the book's \
                vocabulary joined by single hyphens",
        found: misnamed,
        #[cfg(test)]
        breakers: &[(
            tests::fixtures::misnamed,
            &[
                "CLI-004 --Cache",
                "CLI-004 --cfg-dir",
                "CLI-004 --dry--run",
                "CLI-004 atomos Validate",
                "CLI-004 atomos __cfg",
            ],
        )],
    },
    Check {
        verifies: &["CLI-006"],
        class: Class::Positive,
        statement: "a command or an option is hidden exactly where its command is not for people, \
                named `__`",
        found: hidden_outside_internal_commands,
        #[cfg(test)]
        breakers: &[(
            tests::fixtures::hidden_wrongly,
            &[
                "CLI-006 atomos __sandbox",
                "CLI-006 atomos build --secretly",
                "CLI-006 atomos validate",
            ],
        )],
    },
    Check {
        verifies: &["CLI-014"],
        class: Class::Positive,
        statement: "inverse verbs pair as `add`/`remove` and `rotate`/`retire`",
        found: unpaired,
        #[cfg(test)]
        breakers: &[(
            tests::fixtures::unpaired,
            &["CLI-014 atomos cache remove", "CLI-014 atomos key retire"],
        )],
    },
    Check {
        verifies: &["CLI-020", "CLI-021", "CLI-022"],
        class: Class::Positive,
        statement: "a positional is the verb's object, named for its kind; one, or two as the \
                book's ordered pair, none hidden; the project is no positional and no value \
                but `--project`'s",
        found: positionals_off_their_object,
        #[cfg(test)]
        breakers: &[(
            tests::fixtures::positionals_off_their_object,
            &[
                "CLI-020 atomos test <FILE>",
                "CLI-021 atomos approve",
                "CLI-021 atomos build",
                "CLI-021 atomos scan",
                "CLI-022 atomos publish",
                "CLI-022 atomos validate",
            ],
        )],
    },
    Check {
        verifies: &["CLI-030"],
        class: Class::Security(
            "a value on the command line is read by every user of the machine from \
             `/proc/<pid>/cmdline` and kept in the shell's history",
        ),
        statement: "a flag whose name names a secret and that takes a value names the secret's file",
        found: secrets_as_values,
        #[cfg(test)]
        breakers: &[(
            tests::fixtures::secret_as_a_value,
            &["CLI-030 --passphrase"],
        )],
    },
    Check {
        verifies: &["CLI-035", "CLI-036"],
        class: Class::Positive,
        statement: "a long name means one thing: the same short name, value, help and action \
                wherever it is, the common table's where it is one of them, and only the \
                table's short names",
        found: flags_of_two_meanings,
        #[cfg(test)]
        breakers: &[(
            tests::fixtures::flags_of_two_meanings,
            &[
                "CLI-035 --keys",
                "CLI-035 --machine",
                "CLI-036 -c --cache",
                "CLI-036 -f",
            ],
        )],
    },
    Check {
        verifies: &["CLI-037"],
        class: Class::Positive,
        statement: "a flag is a switch or takes values: never a count, never a switch that unsets",
        found: counted_or_unsetting,
        #[cfg(test)]
        breakers: &[(
            tests::fixtures::counted_or_unsetting,
            &["CLI-037 --fresh", "CLI-037 -q"],
        )],
    },
    Check {
        verifies: &["CLI-038"],
        class: Class::Positive,
        statement: "`-v/--verbose`, `-y/--yes[=<NAME>]` and `--json` are given once, at the top, \
                for every command, and nothing else is global, anywhere",
        found: globals_off_the_table,
        #[cfg(test)]
        breakers: &[
            (
                tests::fixtures::global_missing,
                &["CLI-038 atomos --cache", "CLI-038 atomos --json"],
            ),
            (
                tests::fixtures::yes_with_a_bare_value,
                &["CLI-038 atomos --yes"],
            ),
            (
                tests::fixtures::global_on_a_noun,
                &["CLI-038 atomos vault --cache"],
            ),
        ],
    },
    Check {
        verifies: &["CLI-060"],
        class: Class::Positive,
        statement: "every command whose verb changes state, or is no verb of the book's, takes \
                `-n/--dry-run`",
        found: changing_without_rehearsal,
        #[cfg(test)]
        breakers: &[(
            tests::fixtures::changing_without_dry_run,
            &["CLI-060 atomos cache collect", "CLI-060 atomos install"],
        )],
    },
    Check {
        verifies: &["CLI-070"],
        class: Class::Positive,
        statement: "every command says what it does in one line of at most 72 columns, capitalised, \
                with no full stop, and every argument has help",
        found: unhelpful,
        #[cfg(test)]
        breakers: &[(
            tests::fixtures::unhelpful,
            &[
                "CLI-070 atomos build --fresh",
                "CLI-070 atomos doctor",
                "CLI-070 atomos scan",
                "CLI-070 atomos scan <BILL>",
                "CLI-070 atomos validate",
            ],
        )],
    },
    Check {
        verifies: &["CLI-082"],
        class: Class::Positive,
        statement: "a command and a flag have no alias, and a command is named whole: no prefix of \
                a command's name taken for it -- a long name's prefix is GNU's, and the reader of \
                atomos-arguments holds it once atomos is read by it (M3.220)",
        found: aliased_or_inferred,
        #[cfg(test)]
        breakers: &[
            (
                tests::fixtures::aliased,
                &["CLI-082 atomos build", "CLI-082 atomos validate"],
            ),
            (
                tests::fixtures::inferred_commands,
                &[
                    "CLI-082 atomos __sandbox",
                    "CLI-082 atomos build",
                    "CLI-082 atomos vault",
                    "CLI-082 atomos vault add",
                    "CLI-082 atomos vault remove",
                    "CLI-082 atomos vault rename",
                ],
            ),
        ],
    },
];

/// Every departure of `grammar` from the standard, by every check, each once,
/// in order.
#[must_use]
pub fn departures(grammar: &Command) -> Vec<Departure> {
    let found: BTreeSet<Departure> = CHECKS
        .iter()
        .flat_map(|check| (check.found)(grammar))
        .collect();
    found.into_iter().collect()
}

/// The departures `rule` finds at `subjects`.
fn at(rule: &'static str, subjects: impl IntoIterator<Item = String>) -> Vec<Departure> {
    subjects
        .into_iter()
        .map(|subject| Departure { rule, subject })
        .collect()
}

/// CLI-001: a command more than two words below `atomos`.
fn deeper_than_two(grammar: &Command) -> Vec<Departure> {
    at(
        "CLI-001",
        nodes(grammar)
            .iter()
            .filter(|node| node.words.len() > 3)
            .map(Node::path),
    )
}

/// CLI-002, CLI-003, CLI-010: a top-level verb, a noun or a verb that the
/// book's lists do not have.
fn outside_the_lists(grammar: &Command) -> Vec<Departure> {
    let mut found = Vec::new();
    for node in nodes(grammar).iter().filter(|node| !node.internal()) {
        let word = node.words.last().map_or("", String::as_str);
        let (rule, listed) = match (node.words.len(), node.command.has_subcommands()) {
            (2, false) => ("CLI-002", TOP_LEVEL.iter().any(|verb| verb.word == word)),
            (2, true) => ("CLI-003", NOUNS.contains(&word)),
            (3, _) => ("CLI-010", VERBS.iter().any(|verb| verb.word == word)),
            _ => continue,
        };
        if !listed {
            found.push(Departure {
                rule,
                subject: node.path(),
            });
        }
    }
    found
}

/// Whether `name` is words of the vocabulary joined by single hyphens
/// (CLI-004): every word of [`WORDS`], [`ACRONYMS`] and [`ABBREVIATIONS`]
/// is lower-case ASCII, so the name's form is held with its words.
fn named_whole(name: &str) -> bool {
    name.split('-').all(|word| {
        WORDS.contains(&word) || ACRONYMS.contains(&word) || ABBREVIATIONS.contains(&word)
    })
}

/// CLI-004: a command or a long name not made of the vocabulary's words.
fn misnamed(grammar: &Command) -> Vec<Departure> {
    let mut found = BTreeSet::new();
    for node in nodes(grammar).iter().skip(1) {
        let name = node.words.last().map_or("", String::as_str);
        if !named_whole(name.trim_start_matches("__")) {
            found.insert(node.path());
        }
        for long in node.own().filter_map(Arg::get_long) {
            if !named_whole(long) {
                found.insert(format!("--{long}"));
            }
        }
    }
    at("CLI-004", found)
}

/// CLI-006: a command hidden that is for people, or one for nobody shown;
/// an option hidden on a command for people.
fn hidden_outside_internal_commands(grammar: &Command) -> Vec<Departure> {
    let mut found = Vec::new();
    for node in nodes(grammar).iter().skip(1) {
        let named = node.words.last().is_some_and(|word| word.starts_with("__"));
        if node.command.is_hide_set() != named {
            found.push(Departure {
                rule: "CLI-006",
                subject: node.path(),
            });
        }
        if !node.internal() {
            for option in node
                .own()
                .filter(|argument| !argument.is_positional() && argument.is_hide_set())
            {
                found.push(Departure {
                    rule: "CLI-006",
                    subject: format!("{} {}", node.path(), flag_of(option)),
                });
            }
        }
    }
    found
}

/// CLI-014: a noun whose verbs take away what none of them puts in.
fn unpaired(grammar: &Command) -> Vec<Departure> {
    let mut found = Vec::new();
    for node in nodes(grammar)
        .iter()
        .filter(|node| node.words.len() == 2 && node.command.has_subcommands())
    {
        let verbs: BTreeSet<&str> = node
            .command
            .get_subcommands()
            .map(Command::get_name)
            .collect();
        for (verb, inverse) in [("remove", "add"), ("retire", "rotate")] {
            if verbs.contains(verb) && !verbs.contains(inverse) {
                found.push(Departure {
                    rule: "CLI-014",
                    subject: format!("{} {verb}", node.path()),
                });
            }
        }
    }
    found
}

/// The names of an argument's values: its value names, or its own name in
/// capitals.
fn value_names(argument: &Arg) -> Vec<String> {
    argument.get_value_names().map_or_else(
        || vec![argument.get_id().as_str().to_ascii_uppercase()],
        |names| names.iter().map(ToString::to_string).collect(),
    )
}

/// CLI-020, CLI-021, CLI-022: a positional that is not the verb's object;
/// two that are no ordered pair, more than two, or one hidden; the project
/// as a positional or the value of a flag other than `--project`.
fn positionals_off_their_object(grammar: &Command) -> Vec<Departure> {
    let mut found = BTreeSet::new();
    for node in nodes(grammar).iter().filter(|node| !node.internal()) {
        let positionals: Vec<&Arg> = node
            .own()
            .filter(|argument| argument.is_positional())
            .collect();
        let objects: Vec<String> = positionals
            .iter()
            .flat_map(|one| value_names(one))
            .filter(|name| name != PROJECT)
            .collect();
        // An optional or repeated positional before another is clap's to
        // refuse: it does not build such a grammar.
        let shown = positionals.iter().all(|one| !one.is_hide_set());
        let counted = objects.len() < 2 || PAIRS.iter().any(|pair| objects[..] == pair[..]);
        if !(shown && counted) {
            found.insert(Departure {
                rule: "CLI-021",
                subject: node.path(),
            });
        }
        if node
            .own()
            .any(|argument| value_names(argument).iter().any(|name| name == PROJECT))
        {
            found.insert(Departure {
                rule: "CLI-022",
                subject: node.path(),
            });
        }
        for name in objects
            .iter()
            .filter(|name| !OBJECTS.contains(&name.as_str()))
        {
            found.insert(Departure {
                rule: "CLI-020",
                subject: format!("{} <{name}>", node.path()),
            });
        }
    }
    found.into_iter().collect()
}

/// CLI-030: a flag that takes a value and names a secret, other than the
/// secret's file.
fn secrets_as_values(grammar: &Command) -> Vec<Departure> {
    let mut found = BTreeSet::new();
    for node in nodes(grammar) {
        for flag in node.own().filter(|argument| takes_values(argument)) {
            let Some(long) = flag.get_long() else {
                continue;
            };
            let words: Vec<&str> = long.split('-').collect();
            if words.iter().any(|word| SECRETS.contains(word)) && words.last() != Some(&"file") {
                found.insert(format!("--{long}"));
            }
        }
    }
    at("CLI-030", found)
}

/// How an argument is named in a subject: `--keys`, `-q` where it has no
/// long name, or a positional's `<NAME>`.
fn flag_of(argument: &Arg) -> String {
    match (argument.get_long(), argument.get_short()) {
        (Some(long), _) => format!("--{long}"),
        (None, Some(short)) => format!("-{short}"),
        (None, None) => format!("<{}>", value_names(argument).join(" ")),
    }
}

/// What a flag is, all of it that must be the same wherever its long name
/// is: its short name, its values' names and number, its help and its
/// action.
fn signature(flag: &Arg) -> String {
    format!(
        "{:?} {:?} {:?} {:?} {:?}",
        flag.get_short(),
        flag.get_value_names(),
        flag.get_num_args(),
        flag.get_help().map(ToString::to_string),
        flag.get_action()
    )
}

/// The common table's row of `long`.
fn common(long: &str) -> Option<&'static Flag> {
    COMMON_FLAGS.iter().find(|flag| flag.long == long)
}

/// Whether `flag` is spelled as the common table's `row` spells it: a
/// switch's value name, which clap's derive gives every field, is none.
fn as_the_table_has_it(flag: &Arg, row: &Flag) -> bool {
    let value = flag
        .get_value_names()
        .and_then(<[clap::builder::Str]>::first)
        .filter(|_| takes_values(flag))
        .map(ToString::to_string);
    flag.get_short() == row.short
        && value.as_deref() == row.value
        && flag.is_global_set() == row.global
}

/// CLI-035, CLI-036: a long name with two meanings, a common flag spelled
/// otherwise than the table, a short name the table does not have.
fn flags_of_two_meanings(grammar: &Command) -> Vec<Departure> {
    let mut by_long: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut found = BTreeSet::new();
    for node in nodes(grammar) {
        for flag in node.own().filter(|argument| !argument.is_positional()) {
            if let Some(short) = flag.get_short()
                && flag
                    .get_long()
                    .and_then(common)
                    .is_none_or(|row| row.short != Some(short))
            {
                found.insert(Departure {
                    rule: "CLI-036",
                    subject: flag
                        .get_long()
                        .map_or_else(|| format!("-{short}"), |long| format!("-{short} --{long}")),
                });
            }
            let Some(long) = flag.get_long() else {
                continue;
            };
            by_long
                .entry(long.to_owned())
                .or_default()
                .insert(signature(flag));
            if common(long).is_some_and(|row| !as_the_table_has_it(flag, row)) {
                found.insert(Departure {
                    rule: "CLI-035",
                    subject: format!("--{long}"),
                });
            }
        }
    }
    for (long, signatures) in by_long {
        if signatures.len() > 1 {
            found.insert(Departure {
                rule: "CLI-035",
                subject: format!("--{long}"),
            });
        }
    }
    found.into_iter().collect()
}

/// CLI-037: a flag counted, or a switch that sets false.
fn counted_or_unsetting(grammar: &Command) -> Vec<Departure> {
    let mut found = BTreeSet::new();
    for node in nodes(grammar) {
        for flag in node.own() {
            if matches!(flag.get_action(), ArgAction::Count | ArgAction::SetFalse) {
                found.insert(flag_of(flag));
            }
        }
    }
    at("CLI-037", found)
}

/// CLI-038: a global flag of the table not at the top as the table has it,
/// `--yes` taking its name otherwise than `--yes=<NAME>` (decision 0133),
/// or any other global flag, at the top or below it.
fn globals_off_the_table(grammar: &Command) -> Vec<Departure> {
    let every = nodes(grammar);
    let mut found = Vec::new();
    for top in every.iter().take(1) {
        for row in COMMON_FLAGS.iter().filter(|row| row.global) {
            let held = top
                .own()
                .find(|flag| flag.get_long() == Some(row.long))
                .is_some_and(|flag| {
                    as_the_table_has_it(flag, row)
                        && (row.value.is_none()
                            || (flag.is_require_equals_set()
                                && flag
                                    .get_num_args()
                                    .is_some_and(|range| range.min_values() == 0)))
                });
            if !held {
                found.push(Departure {
                    rule: "CLI-038",
                    subject: format!("{} --{}", top.path(), row.long),
                });
            }
        }
    }
    for node in &every {
        for flag in node.own().filter(|argument| argument.is_global_set()) {
            let tabled = node.words.len() == 1
                && flag
                    .get_long()
                    .and_then(common)
                    .is_some_and(|row| row.global);
            if !tabled {
                found.push(Departure {
                    rule: "CLI-038",
                    subject: format!("{} {}", node.path(), flag_of(flag)),
                });
            }
        }
    }
    found
}

/// The verb of `node` as the book lists it, where it does.
fn verb_of(node: &Node) -> Option<&'static Verb> {
    let word = node.words.last()?;
    let listed = if node.words.len() == 2 {
        TOP_LEVEL
    } else {
        VERBS
    };
    listed.iter().find(|verb| verb.word == word)
}

/// CLI-060: a command whose verb changes state, or is none of the book's,
/// without `--dry-run`.
fn changing_without_rehearsal(grammar: &Command) -> Vec<Departure> {
    at(
        "CLI-060",
        nodes(grammar)
            .iter()
            .filter(|node| !node.internal() && !node.command.has_subcommands())
            .filter(|node| verb_of(node).is_none_or(|verb| verb.changes))
            .filter(|node| {
                !node
                    .command
                    .get_arguments()
                    .any(|argument| argument.get_long() == Some("dry-run"))
            })
            .map(Node::path),
    )
}

/// Whether `about` is a command's first help line as the standard has it.
fn says_what_it_does(about: &str) -> bool {
    about.len() <= ABOUT_COLUMNS
        && !about.contains('\n')
        && about.starts_with(|letter: char| letter.is_ascii_uppercase())
        && !about.ends_with('.')
}

/// CLI-070: a command for people without its line, or with one of another
/// form; an argument without help.
fn unhelpful(grammar: &Command) -> Vec<Departure> {
    let mut found = Vec::new();
    for node in nodes(grammar).iter().filter(|node| !node.internal()) {
        let about = node.command.get_about().map(ToString::to_string);
        if !about.as_deref().is_some_and(says_what_it_does) {
            found.push(Departure {
                rule: "CLI-070",
                subject: node.path(),
            });
        }
        for argument in node.own().filter(|argument| argument.get_help().is_none()) {
            found.push(Departure {
                rule: "CLI-070",
                subject: format!("{} {}", node.path(), flag_of(argument)),
            });
        }
    }
    found
}

/// Whether the grammar takes `words`, of which the last is a name cut
/// short: refused as no command or no argument, it is not taken.
fn taken(grammar: &Command, words: &[String]) -> bool {
    match grammar.clone().try_get_matches_from(words) {
        Ok(_) => true,
        Err(error) => !matches!(
            error.kind(),
            ErrorKind::InvalidSubcommand | ErrorKind::UnknownArgument
        ),
    }
}

/// The commands of `names` that the grammar takes below `node` cut by their
/// last letter: the prefixes it infers, where no other of `names` begins
/// so.
fn inferred<'a>(grammar: &Command, node: &Node, names: &BTreeSet<&'a str>) -> Vec<&'a str> {
    names
        .iter()
        .copied()
        .filter(|name| {
            let cut = name
                .char_indices()
                .last()
                .map_or("", |(last, _)| &name[..last]);
            let mut words = node.words.clone();
            words.push(cut.to_owned());
            !cut.is_empty()
                && names.iter().filter(|other| other.starts_with(cut)).count() == 1
                && taken(grammar, &words)
        })
        .collect()
}

/// CLI-082: an alias of a command or a flag, or a command taken by a prefix
/// of its name. A long name taken by a prefix is GNU's way, the standard's
/// since 2026-12-24 (decision 0285 as amended), and no departure.
fn aliased_or_inferred(grammar: &Command) -> Vec<Departure> {
    let mut found = BTreeSet::new();
    for node in nodes(grammar) {
        let command = &node.command;
        let aliased = command.get_all_aliases().next().is_some()
            || command.get_all_short_flag_aliases().next().is_some()
            || command.get_all_long_flag_aliases().next().is_some()
            || node.own().any(|argument| {
                argument.get_all_aliases().is_some() || argument.get_all_short_aliases().is_some()
            });
        if aliased {
            found.insert(node.path());
        }
        let commands: BTreeSet<&str> = command.get_subcommands().map(Command::get_name).collect();
        for name in inferred(grammar, &node, &commands) {
            found.insert(format!("{} {name}", node.path()));
        }
    }
    at("CLI-082", found)
}

#[cfg(test)]
mod tests {
    //! The standard held to the grammar: each check proved on the grammars
    //! that break it and on one that keeps every rule, the book and the
    //! checks one standard, and the real grammar's departures the gaps
    //! list's rows, no more and no fewer.

    use std::collections::{BTreeMap, BTreeSet};

    // The one reading of the book's tables and rules and of a gaps list,
    // atomos-conformance's, shared with cargo xtask's checks (the
    // coordinator's ruling of 2026-12-27; 25-climove moves the rest).
    use atomos_conformance::command_line::{listed, rules, table};
    use clap::{Arg, Command};

    use super::{
        ABBREVIATIONS, ACRONYMS, CHECKS, COMMON_FLAGS, Class, Departure, NOUNS, OBJECTS, PAIRS,
        TOP_LEVEL, VERBS, WORDS, departures,
    };

    /// The book, by the path the affected selection reads to run these tests again
    /// when it changes.
    const BOOK: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/cli/standard.md");

    /// The gaps list, by the path the affected selection reads likewise.
    const GAPS: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../ci/cli-standard-gaps.tsv"
    );

    /// The grammars the checks are proved on: one that keeps every rule,
    /// and each of the others one way of breaking one check.
    pub(super) mod fixtures {
        use clap::{Arg, ArgAction, Command};

        /// The global flags, as the table has them, and nothing else.
        pub(in super::super) fn top() -> Command {
            Command::new("atomos")
                .about("Build images")
                .arg(
                    Arg::new("verbose")
                        .short('v')
                        .long("verbose")
                        .global(true)
                        .action(ArgAction::SetTrue)
                        .help("Show everything"),
                )
                .arg(
                    Arg::new("yes")
                        .short('y')
                        .long("yes")
                        .global(true)
                        .value_name("NAME")
                        .num_args(0..=1)
                        .require_equals(true)
                        .help("Nobody is there"),
                )
                .arg(
                    Arg::new("json")
                        .long("json")
                        .global(true)
                        .action(ArgAction::SetTrue)
                        .help("Answer in JSON"),
                )
        }

        /// A rehearsal, as every changing command takes it.
        fn dry_run() -> Arg {
            Arg::new("dry-run")
                .short('n')
                .long("dry-run")
                .action(ArgAction::SetTrue)
                .help("Change nothing")
        }

        /// The project, as every command that reads one takes it.
        fn project() -> Arg {
            Arg::new("project")
                .short('p')
                .long("project")
                .value_name("PATH")
                .help("The project")
        }

        /// A required positional of one value, named for its object.
        fn object(name: &'static str) -> Arg {
            Arg::new(name)
                .value_name(name)
                .required(true)
                .help("The object")
        }

        /// A grammar that keeps every rule: a top-level verb, a noun with an
        /// inverse pair and the ordered pair of objects, a secret's file,
        /// and a command for nobody, hidden with its option.
        pub(in super::super) fn conforming() -> Command {
            top()
                .subcommand(
                    Command::new("build")
                        .about("Build the project's machines")
                        .arg(dry_run())
                        .arg(project())
                        .arg(
                            Arg::new("machines")
                                .value_name("MACHINE")
                                .num_args(0..)
                                .help("The machines"),
                        ),
                )
                .subcommand(
                    Command::new("vault")
                        .about("The project's vault of secrets")
                        .subcommand(
                            Command::new("add")
                                .about("Add an entry")
                                .arg(dry_run())
                                .arg(project())
                                .arg(object("ENTRY"))
                                .arg(
                                    Arg::new("recovery-key-file")
                                        .long("recovery-key-file")
                                        .value_name("FILE")
                                        .help("The recovery key's file"),
                                ),
                        )
                        .subcommand(
                            Command::new("remove")
                                .about("Remove an entry")
                                .arg(dry_run())
                                .arg(project())
                                .arg(object("ENTRY")),
                        )
                        .subcommand(
                            Command::new("rename")
                                .about("Rename an entry")
                                .arg(dry_run())
                                .arg(object("FROM"))
                                .arg(object("TO")),
                        ),
                )
                .subcommand(
                    Command::new("__sandbox")
                        .hide(true)
                        .arg(Arg::new("image").long("image").hide(true)),
                )
        }

        /// A command three words below `atomos`.
        pub(in super::super) fn three_deep() -> Command {
            conforming().subcommand(
                Command::new("key").about("Keys").subcommand(
                    Command::new("rotate")
                        .about("Rotate a key")
                        .subcommand(Command::new("recovery").about("The recovery key")),
                ),
            )
        }

        /// A top-level verb, a noun and a verb none of the lists has.
        pub(in super::super) fn off_the_lists() -> Command {
            conforming()
                .subcommand(Command::new("render").about("Render a machine"))
                .subcommand(
                    Command::new("settings")
                        .about("Settings")
                        .subcommand(Command::new("show").about("Show them")),
                )
                .subcommand(
                    Command::new("cache")
                        .about("The cache")
                        .subcommand(Command::new("collect").about("Collect it")),
                )
        }

        /// A command in capitals, one for nobody of a word the vocabulary
        /// lacks, a long name in capitals, one of a word it lacks, and one
        /// with an empty word.
        pub(in super::super) fn misnamed() -> Command {
            conforming()
                .subcommand(Command::new("Validate").about("Validate it"))
                .subcommand(Command::new("__cfg").hide(true))
                .mut_subcommand("build", |build| {
                    build
                        .arg(Arg::new("cache").long("Cache").help("The cache"))
                        .arg(Arg::new("cfg-dir").long("cfg-dir").help("Its directory"))
                        .arg(
                            Arg::new("dry--run")
                                .long("dry--run")
                                .action(ArgAction::SetTrue)
                                .help("Twice"),
                        )
                })
        }

        /// A command for people hidden, one for nobody shown, and an option
        /// of a command for people hidden.
        pub(in super::super) fn hidden_wrongly() -> Command {
            conforming()
                .subcommand(Command::new("validate").about("Validate it").hide(true))
                .mut_subcommand("__sandbox", |sandbox| sandbox.hide(false))
                .mut_subcommand("build", |build| {
                    build.arg(
                        Arg::new("secretly")
                            .long("secretly")
                            .hide(true)
                            .help("Hidden"),
                    )
                })
        }

        /// A noun that removes what it never adds, and one that retires
        /// what it never rotates.
        pub(in super::super) fn unpaired() -> Command {
            conforming()
                .subcommand(
                    Command::new("cache")
                        .about("The cache")
                        .subcommand(Command::new("remove").about("Remove it")),
                )
                .subcommand(
                    Command::new("key")
                        .about("Keys")
                        .subcommand(Command::new("retire").about("Retire it")),
                )
        }

        /// A positional named for no object, one hidden, three, two that
        /// are no ordered pair, the project as a positional and as another
        /// flag's value.
        pub(in super::super) fn positionals_off_their_object() -> Command {
            conforming()
                .subcommand(
                    Command::new("test")
                        .about("Test an image")
                        .arg(Arg::new("file").help("It")),
                )
                .mut_subcommand("build", |build| {
                    build.mut_arg("machines", |machines| machines.hide(true))
                })
                .subcommand(
                    Command::new("scan")
                        .about("Scan a bill")
                        .arg(object("NAME"))
                        .arg(object("BILL"))
                        .arg(object("IMAGE")),
                )
                .subcommand(
                    Command::new("approve")
                        .about("Approve a statement")
                        .arg(object("STATEMENT"))
                        .arg(object("MACHINE")),
                )
                .subcommand(
                    Command::new("validate")
                        .about("Validate the project")
                        .arg(Arg::new("config").value_name("CONFIG").help("It")),
                )
                .subcommand(
                    Command::new("publish").about("Publish it").arg(
                        Arg::new("config")
                            .long("config")
                            .value_name("CONFIG")
                            .help("It"),
                    ),
                )
        }

        /// A secret given as a flag's value, beside a secret's file and a
        /// switch named for a secret, which keep the rule.
        pub(in super::super) fn secret_as_a_value() -> Command {
            conforming().mut_subcommand("build", |build| {
                build
                    .arg(
                        Arg::new("passphrase")
                            .long("passphrase")
                            .help("A passphrase"),
                    )
                    .arg(
                        Arg::new("token-file")
                            .long("token-file")
                            .help("A token's file"),
                    )
                    .arg(
                        Arg::new("secret")
                            .long("secret")
                            .action(ArgAction::SetTrue)
                            .help("Ask for the secret"),
                    )
            })
        }

        /// One long name with two helps, a common flag spelled otherwise
        /// than its row (`--machine` without `-m`), and two short names the
        /// table does not have.
        pub(in super::super) fn flags_of_two_meanings() -> Command {
            conforming()
                .mut_subcommand("build", |build| {
                    build
                        .arg(Arg::new("keys").long("keys").help("The keys"))
                        .arg(
                            Arg::new("machine")
                                .long("machine")
                                .value_name("NAME")
                                .help("A machine"),
                        )
                        .arg(Arg::new("cache").short('c').long("cache").help("The cache"))
                        .arg(
                            Arg::new("fast")
                                .short('f')
                                .action(ArgAction::SetTrue)
                                .help("Fast"),
                        )
                })
                .mut_subcommand("vault", |vault| {
                    vault.mut_subcommand("add", |add| {
                        add.arg(Arg::new("keys").long("keys").help("Other keys"))
                    })
                })
        }

        /// A counted flag and a switch that unsets.
        pub(in super::super) fn counted_or_unsetting() -> Command {
            conforming().mut_subcommand("build", |build| {
                build
                    .arg(
                        Arg::new("quiet")
                            .short('q')
                            .action(ArgAction::Count)
                            .help("Less"),
                    )
                    .arg(
                        Arg::new("fresh")
                            .long("fresh")
                            .action(ArgAction::SetFalse)
                            .help("Not cached"),
                    )
            })
        }

        /// `--json` missing at the top, and a global flag the table does not
        /// have.
        pub(in super::super) fn global_missing() -> Command {
            Command::new("atomos")
                .arg(
                    Arg::new("verbose")
                        .short('v')
                        .long("verbose")
                        .global(true)
                        .action(ArgAction::SetTrue)
                        .help("Show everything"),
                )
                .arg(
                    Arg::new("yes")
                        .short('y')
                        .long("yes")
                        .global(true)
                        .value_name("NAME")
                        .num_args(0..=1)
                        .require_equals(true)
                        .help("Nobody is there"),
                )
                .arg(
                    Arg::new("cache")
                        .long("cache")
                        .global(true)
                        .help("The cache"),
                )
        }

        /// `--yes` whose name is a bare value, `--yes sdc`.
        pub(in super::super) fn yes_with_a_bare_value() -> Command {
            conforming().mut_arg("yes", |yes| yes.require_equals(false).num_args(1))
        }

        /// A global flag declared on a noun.
        pub(in super::super) fn global_on_a_noun() -> Command {
            conforming().mut_subcommand("vault", |vault| {
                vault.arg(
                    Arg::new("cache")
                        .long("cache")
                        .global(true)
                        .help("The cache"),
                )
            })
        }

        /// A changing command and one of a verb the book lacks, neither
        /// able to rehearse, beside a reading one that need not.
        pub(in super::super) fn changing_without_dry_run() -> Command {
            conforming()
                .subcommand(Command::new("install").about("Install a machine"))
                .subcommand(Command::new("validate").about("Validate the project"))
                .subcommand(
                    Command::new("cache")
                        .about("The cache")
                        .subcommand(Command::new("collect").about("Collect it")),
                )
        }

        /// A command's line too long and ending in a full stop, one not
        /// capitalised, one without a line, and two arguments without help.
        pub(in super::super) fn unhelpful() -> Command {
            conforming()
                .subcommand(Command::new("validate").about(
                    "Check a configuration without building anything, and say every error it \
                     finds.",
                ))
                .subcommand(
                    Command::new("scan")
                        .about("scan a bill")
                        .arg(Arg::new("bill").value_name("BILL")),
                )
                .subcommand(Command::new("doctor"))
                .mut_subcommand("build", |build| build.arg(Arg::new("fresh").long("fresh")))
        }

        /// A command with an alias, and a command whose flag has one.
        pub(in super::super) fn aliased() -> Command {
            conforming()
                .subcommand(Command::new("validate").about("Validate it").alias("check"))
                .mut_subcommand("build", |build| {
                    build.arg(
                        Arg::new("fresh")
                            .long("fresh")
                            .alias("new")
                            .action(ArgAction::SetTrue)
                            .help("Fresh"),
                    )
                })
        }

        /// Every command taken by a prefix of its name.
        pub(in super::super) fn inferred_commands() -> Command {
            conforming().infer_subcommands(true)
        }

        /// Every long name taken by a prefix of it, as GNU's `getopt_long`
        /// takes it: no departure from CLI-082.
        pub(in super::super) fn inferred_flags() -> Command {
            top().infer_long_args(true)
        }
    }

    /// Verifies: CLI-001, CLI-002, CLI-003, CLI-004, CLI-006, CLI-010, CLI-014, CLI-020, CLI-021, CLI-022, CLI-030, CLI-035, CLI-036, CLI-037, CLI-038, CLI-060, CLI-070, CLI-082.
    #[test]
    fn every_check_finds_exactly_its_breakers_departures_and_none_in_the_conforming_grammar() {
        // Technique: partition -- per check, grammars breaking each rule it
        // holds in each way, and one that keeps every rule. Oracle: the
        // rule's own statement in the book, by which each departure listed
        // is one and no other is.
        let conforming = fixtures::conforming();
        for check in CHECKS {
            let mut broken = BTreeSet::new();
            for (grammar, expected) in check.breakers {
                let mut found: Vec<String> = (check.found)(&grammar())
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                found.sort();
                assert_eq!(found, *expected, "{}", check.statement);
                broken.extend(
                    found
                        .iter()
                        .filter_map(|one| one.split(' ').next())
                        .map(str::to_owned),
                );
            }
            let held: BTreeSet<String> = check
                .verifies
                .iter()
                .map(|rule| (*rule).to_owned())
                .collect();
            assert_eq!(
                broken, held,
                "{}: every rule it holds broken",
                check.statement
            );
            assert_eq!(
                (check.found)(&conforming),
                Vec::new(),
                "{}",
                check.statement
            );
        }
        assert_eq!(departures(&conforming), Vec::new());
    }

    /// Verifies: CLI-082, as amended 2026-12-24. Technique: partition (a
    /// grammar that takes every long name by a prefix). Oracle:
    /// specification (a long name's unambiguous prefix is GNU's, and the
    /// standard's).
    #[test]
    fn a_long_name_taken_by_a_prefix_is_no_departure_from_cli_082() {
        let prefixed = fixtures::inferred_flags();
        assert!(
            departures(&prefixed)
                .iter()
                .all(|departure| departure.rule != "CLI-082"),
            "{:?}",
            departures(&prefixed)
        );
        assert_eq!(departures(&fixtures::top()), departures(&prefixed));
    }

    /// Verifies: CLI-021, its last clause: an optional or repeated
    /// positional stands last, which clap holds by refusing to build any
    /// other order.
    #[test]
    fn clap_refuses_a_positional_after_an_optional_one_and_takes_the_real_and_conforming_grammars()
    {
        // Technique: one breaker and two passers of clap's own consistency
        // check. Oracle: clap_builder's `assert_app`, which panics on an
        // optional positional before a required one -- shown here, so that
        // the real grammar's passing it holds the clause -- and the
        // conforming grammar, on which every check is proved, a grammar
        // clap takes.
        let breaker = std::panic::catch_unwind(|| {
            Command::new("atomos")
                .arg(Arg::new("first").value_name("NAME"))
                .arg(Arg::new("second").value_name("ENTRY").required(true))
                .debug_assert();
        });
        assert!(breaker.is_err(), "clap builds an optional positional first");
        fixtures::conforming().debug_assert();
        crate::command_line::command().debug_assert();
    }

    /// Verifies: STD-UNI-09.
    #[test]
    fn a_departure_is_said_as_its_rule_and_its_subject_and_a_class_by_its_letter() {
        // Technique: example per form. Oracle: decision 0279's debt-row
        // form, `<rule> <subject>` (draft, §5), and its class letters (§2).
        let departure = Departure {
            rule: "CLI-022",
            subject: "atomos vault set".to_owned(),
        };
        assert_eq!(departure.to_string(), "CLI-022 atomos vault set");
        assert_eq!(Class::Positive.letter(), 'P');
        assert_eq!(Class::Security("a reason").letter(), 'S');
    }

    /// Verifies: CLI-004.
    #[test]
    fn the_vocabulary_is_the_one_the_conformance_checks_hold_every_tree_to() {
        // Technique: model equality. Oracle: atomos_conformance's lists,
        // whose own test holds each word to CLI-004's form, once and of one
        // kind: clap's tree and the trees of atomos-arguments are judged by
        // one vocabulary, so a word one takes the other cannot refuse.
        assert_eq!(WORDS, atomos_conformance::command_line::WORDS);
        assert_eq!(ACRONYMS, atomos_conformance::command_line::ACRONYMS);
        assert_eq!(
            ABBREVIATIONS,
            atomos_conformance::command_line::ABBREVIATIONS
        );
    }

    /// Where the column `name` stands in the book's table whose header
    /// begins with `header`.
    fn column(book: &str, header: &str, name: &str) -> usize {
        let line = book
            .lines()
            .find(|line| line.starts_with(header))
            .unwrap_or_default();
        let at = line
            .trim_matches('|')
            .split(" | ")
            .position(|cell| cell.trim() == name);
        assert!(
            at.is_some(),
            "the book's table `{header}` has a column `{name}`"
        );
        at.unwrap_or_default()
    }

    /// The rows of the book's table whose header begins with `header`, which
    /// the book has.
    fn rows(book: &str, header: &str) -> Vec<Vec<String>> {
        table(book, header).unwrap_or_else(|| panic!("the book has a table `{header}`"))
    }

    /// The book's text.
    fn book() -> String {
        std::fs::read_to_string(BOOK).expect("docs/cli/standard.md is readable")
    }

    /// Verifies: CLI-002, CLI-003, CLI-004, CLI-010, CLI-020, CLI-021, CLI-035.
    #[test]
    fn the_book_s_lists_are_the_ones_the_grammar_is_held_to() {
        // Technique: model equality. Oracle: the book, the standard people
        // read; each list here must be its table's first columns.
        let book = book();
        let changes = |cell: &str| match cell {
            "yes" => true,
            "no" => false,
            other => panic!("`{other}` says neither yes nor no"),
        };
        let top: Vec<(String, bool)> = rows(&book, "| Top-level verb |")
            .iter()
            .map(|row| (row[0].clone(), changes(&row[1])))
            .collect();
        let held: Vec<(String, bool)> = TOP_LEVEL
            .iter()
            .map(|verb| (verb.word.to_owned(), verb.changes))
            .collect();
        assert_eq!(top, held, "the top-level verbs");
        // The vocabulary is every suite's (CLI-171): `atomos`'s verbs are
        // its rows whose suites name `atomos`.
        let suites = column(&book, "| Verb |", "Suites");
        let verbs: Vec<(String, bool)> = rows(&book, "| Verb |")
            .iter()
            .filter(|row| {
                row[suites]
                    .split(", ")
                    .any(|suite| suite.trim_matches('`') == "atomos")
            })
            .map(|row| (row[0].clone(), changes(&row[1])))
            .collect();
        let held: Vec<(String, bool)> = VERBS
            .iter()
            .map(|verb| (verb.word.to_owned(), verb.changes))
            .collect();
        assert_eq!(verbs, held, "the verbs");
        let first = |header: &str| -> Vec<String> {
            rows(&book, header)
                .into_iter()
                .map(|row| row[0].clone())
                .collect()
        };
        assert_eq!(first("| Noun |"), NOUNS, "the nouns");
        let objects: Vec<String> = first("| Object |")
            .iter()
            .map(|object| object.trim_matches(['<', '>']).to_owned())
            .collect();
        assert_eq!(objects, OBJECTS, "the objects");
        let pairs: Vec<String> = first("| Pair |");
        let held: Vec<String> = PAIRS
            .iter()
            .map(|[one, two]| format!("<{one}> <{two}>"))
            .collect();
        assert_eq!(pairs, held, "the ordered pairs");
        let vocabulary: BTreeMap<String, Vec<String>> = rows(&book, "| Kind |")
            .into_iter()
            .map(|row| {
                let words = row[1]
                    .split(", ")
                    .map(|word| word.trim_matches('`').to_owned())
                    .collect();
                (row[0].clone(), words)
            })
            .collect();
        let held: BTreeMap<String, Vec<String>> = [
            ("abbreviation", ABBREVIATIONS),
            ("acronym", ACRONYMS),
            ("word", WORDS),
        ]
        .into_iter()
        .map(|(kind, words)| {
            (
                kind.to_owned(),
                words.iter().map(|word| (*word).to_owned()).collect(),
            )
        })
        .collect();
        assert_eq!(vocabulary, held, "the vocabulary");
        let none = |cell: &str| (cell != "--").then(|| cell.to_owned());
        let flags: Vec<(String, Option<String>, Option<String>, bool)> = rows(&book, "| Flag |")
            .iter()
            .map(|row| {
                (
                    row[0].clone(),
                    none(&row[1]),
                    none(&row[2]).map(|value| value.trim_matches(['<', '>']).to_owned()),
                    changes(&row[3]),
                )
            })
            .collect();
        let held: Vec<(String, Option<String>, Option<String>, bool)> = COMMON_FLAGS
            .iter()
            .map(|flag| {
                (
                    format!("--{}", flag.long),
                    flag.short.map(|short| format!("-{short}")),
                    flag.value.map(str::to_owned),
                    flag.global,
                )
            })
            .collect();
        assert_eq!(flags, held, "the common flags");
    }

    /// The rows of the book's table whose header begins with `header`, each
    /// cell as written, its backquotes kept.
    fn written(book: &str, header: &str) -> Vec<Vec<String>> {
        let mut lines = book.lines().skip_while(|line| !line.starts_with(header));
        assert!(lines.next().is_some(), "the book has a table `{header}`");
        lines
            .skip(1)
            .take_while(|line| line.starts_with('|'))
            .map(|line| {
                line.trim_matches('|')
                    .split(" | ")
                    .map(|cell| cell.trim().to_owned())
                    .collect()
            })
            .collect()
    }

    /// The words a cell names in backquotes, each backquoted span's words,
    /// but those of an *italic* span: a verb the block that builds it argues
    /// first (CLI-180).
    fn named(cell: &str) -> Vec<String> {
        let mut upright = String::new();
        for (at, part) in cell.split('*').enumerate() {
            if at % 2 == 0 {
                upright.push_str(part);
            }
        }
        upright
            .split('`')
            .skip(1)
            .step_by(2)
            .flat_map(str::split_whitespace)
            .map(str::to_owned)
            .collect()
    }

    /// The words of a number up to twenty, as the book writes a count.
    const COUNTS: [&str; 20] = [
        "one",
        "two",
        "three",
        "four",
        "five",
        "six",
        "seven",
        "eight",
        "nine",
        "ten",
        "eleven",
        "twelve",
        "thirteen",
        "fourteen",
        "fifteen",
        "sixteen",
        "seventeen",
        "eighteen",
        "nineteen",
        "twenty",
    ];

    /// The names of `atomos`'s commands people see, one word below it:
    /// those that run, and those that group verbs.
    fn top_words() -> (BTreeSet<String>, BTreeSet<String>) {
        let grammar = crate::command_line::command();
        let mut leaves = BTreeSet::new();
        let mut nouns = BTreeSet::new();
        for command in grammar
            .get_subcommands()
            .filter(|command| !command.is_hide_set())
        {
            let name = command.get_name().to_owned();
            if command.has_subcommands() {
                nouns.insert(name);
            } else {
                leaves.insert(name);
            }
        }
        (leaves, nouns)
    }

    /// The verbs the book knows: its vocabulary's rows, every suite's, and
    /// the ruled verbs that enter.
    fn known_verbs(book: &str) -> BTreeSet<String> {
        rows(book, "| Verb |")
            .into_iter()
            .map(|row| row[0].clone())
            .chain(
                written(book, "| Ruled verb |")
                    .iter()
                    .flat_map(|row| named(&row[0])),
            )
            .collect()
    }

    /// Verifies: CLI-002.
    #[test]
    fn the_ruled_top_level_verbs_are_the_held_ones_changed_as_the_book_says() {
        // Technique: model equality and partition (a word that enters, one
        // that leaves the list, one that leaves the grammar). Oracle: the
        // book, its ruled part read beside the list above it (simpler-r35),
        // and the grammar, `atomos`'s commands as they are.
        let book = book();
        let (leaves, _) = top_words();
        let held: BTreeSet<String> = TOP_LEVEL.iter().map(|verb| verb.word.to_owned()).collect();
        let mut ruled = held.clone();
        for row in written(&book, "| Ruled top-level change |") {
            let words = named(&row[0]);
            let [word] = words.as_slice() else {
                panic!("`{}` names one word", row[0]);
            };
            if row[0].ends_with(" enters") {
                assert!(!held.contains(word), "`{word}` enters, and is held");
                ruled.insert(word.clone());
            } else {
                assert!(
                    row[0].contains(" leaves"),
                    "`{}` says neither enters nor leaves",
                    row[0]
                );
                assert!(
                    held.contains(word) || leaves.contains(word),
                    "`{word}` leaves, and is neither held nor a command of the grammar"
                );
                ruled.remove(word);
            }
        }
        let sentence: String = book
            .lines()
            .skip_while(|line| *line != "#### The top-level verbs")
            .skip(2)
            .take_while(|line| !line.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let (count, list) = sentence
            .split_once(": ")
            .expect("the top-level verbs are counted, then named");
        let list = list.split_once(". ").map_or(list, |(words, _)| words);
        let said: BTreeSet<String> = named(list).into_iter().collect();
        assert_eq!(said, ruled, "the ruled top-level verbs");
        assert_eq!(
            COUNTS
                .iter()
                .position(|word| word.eq_ignore_ascii_case(count))
                .map(|at| at + 1),
            Some(ruled.len()),
            "`{count}` counts the ruled top-level verbs"
        );
    }

    /// Verifies: CLI-003, CLI-010, CLI-180.
    #[test]
    fn the_nouns_held_are_the_ruled_ones_built_held_or_leaving() {
        // Technique: partition (a noun built, held, leaving, ruled; a verb
        // upright and one in italics). Oracle: the book's ruled nouns, each
        // state against the list above and the grammar: a built or leaving
        // noun is one of the grammar, a held one none; every upright verb
        // of a ruled noun is a verb the book knows.
        let book = book();
        let (_, nouns) = top_words();
        let known = known_verbs(&book);
        let state = column(&book, "| Ruled noun |", "State");
        let verbs = column(&book, "| Ruled noun |", "Its verbs");
        let mut holds = BTreeSet::new();
        for row in written(&book, "| Ruled noun |") {
            for noun in named(&row[0]) {
                match row[state].as_str() {
                    "built" | "leaves" => {
                        assert!(nouns.contains(&noun), "`{noun}` is no noun of the grammar");
                        holds.insert(noun);
                    }
                    "held" => {
                        assert!(!nouns.contains(&noun), "`{noun}` is a noun of the grammar");
                        holds.insert(noun);
                    }
                    "ruled" => {}
                    other => panic!("`{noun}`'s state `{other}` is none of the four"),
                }
            }
            for verb in named(&row[verbs]) {
                assert!(
                    known.contains(&verb),
                    "`{verb}` of {} is no verb of the vocabulary and no ruled verb",
                    row[0]
                );
            }
        }
        let listed: BTreeSet<String> = NOUNS.iter().map(|noun| (*noun).to_owned()).collect();
        assert_eq!(holds, listed, "the nouns held");
    }

    /// Verifies: CLI-010, CLI-180.
    #[test]
    fn the_ruled_verbs_enter_the_vocabulary_as_the_ruling_of_its_verbs_says() {
        // Technique: partition (a verb of one act, a verb that enters that
        // another suite has, one no suite has, a Not cell). Oracle: the
        // book under the coordinator's ruling of 2026-12-31 05:43
        // (simpler-r48 V2 (a)): the ruled tree's verbs hold, one enters
        // `atomos`'s rows with the block that builds its command, and no Not
        // cell forbids a verb.
        let book = book();
        let known = known_verbs(&book);
        let atomos: BTreeMap<&str, bool> =
            VERBS.iter().map(|verb| (verb.word, verb.changes)).collect();
        for row in written(&book, "| Verb of one act |") {
            for verb in named(&row[0]) {
                assert!(
                    atomos.contains_key(verb.as_str()),
                    "`{verb}` is no row of `atomos`"
                );
            }
        }
        let changing = |cell: &str| cell == "yes";
        let suites: BTreeMap<String, bool> = rows(&book, "| Verb |")
            .into_iter()
            .map(|row| (row[0].clone(), changing(&row[1])))
            .collect();
        for row in written(&book, "| Ruled verb |") {
            for verb in named(&row[0]) {
                assert!(
                    !atomos.contains_key(verb.as_str()),
                    "`{verb}` enters, and is a row of `atomos` already"
                );
                if let Some(changes) = suites.get(&verb) {
                    assert_eq!(
                        *changes,
                        changing(&row[1]),
                        "`{verb}` says two things of change"
                    );
                }
            }
        }
        let not = column(&book, "| Verb |", "Not");
        for row in written(&book, "| Verb |") {
            for forbidden in named(&row[not]) {
                assert!(
                    !known.contains(&forbidden),
                    "{} forbids `{forbidden}`, a verb",
                    row[0]
                );
            }
        }
    }

    /// Verifies: STD-UNI-09.
    #[test]
    fn every_rule_the_book_holds_by_the_tree_is_a_check_s_and_every_check_s_is_the_book_s() {
        // Technique: model equality, both ways. Oracle: the book's check
        // column, which names `tree` and the class for a rule these checks
        // hold, and a security invariant's reason.
        let rules = rules(&book()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let held: BTreeSet<String> = CHECKS
            .iter()
            .flat_map(|check| check.verifies.iter().map(|rule| (*rule).to_owned()))
            .collect();
        let by_tree: BTreeSet<String> = rules
            .iter()
            .filter(|(_, check)| check.starts_with("tree"))
            .map(|(rule, _)| rule.clone())
            .collect();
        assert_eq!(by_tree, held, "the rules the book holds by `tree`");
        for check in CHECKS {
            for rule in check.verifies {
                let said = match check.class {
                    Class::Positive => "tree (P)".to_owned(),
                    Class::Security(reason) => format!("tree (S): {reason}"),
                };
                assert!(
                    rules[*rule].starts_with(&said),
                    "{rule}: the book says `{}`, the check is `{said}`",
                    rules[*rule]
                );
            }
        }
    }

    /// What the test says of departures the gaps list does not name: each
    /// by its rule, its command and what to build, from the statement of
    /// the check that finds it -- never a row to add, as the list only
    /// shrinks and no row is added after it is created (Q-501), its debts
    /// held by decision 0279's debt table.
    fn refused(new: &[&Departure]) -> String {
        let each: Vec<String> = new
            .iter()
            .map(|departure| {
                let statement = CHECKS
                    .iter()
                    .find(|check| check.verifies.contains(&departure.rule))
                    .map_or("", |check| check.statement);
                format!(
                    "{} {}: build it so that {statement}",
                    departure.rule, departure.subject
                )
            })
            .collect();
        format!(
            "the grammar departs from docs/cli/standard.md where ci/cli-standard-gaps.tsv names \
             no debt -- mend the grammar; the list only shrinks, no row is added after it is \
             created (Q-501), and its debts are decision 0279's debt table's \
             (standardsdebt):\n{}",
            each.join("\n")
        )
    }

    /// Verifies: STD-UNI-09.
    #[test]
    fn a_new_departure_is_refused_by_its_rule_its_command_and_what_to_build_never_by_a_row() {
        // Technique: example of the one failure the gaps test reports for a
        // departure. Oracle: Q-501's rule, word for word in the book -- no
        // row is added after it is created -- and CLI-060's check, whose
        // statement says what to build.
        let departure = Departure {
            rule: "CLI-060",
            subject: "atomos key create".to_owned(),
        };
        let said = refused(&[&departure]);
        let rehearsal = CHECKS
            .iter()
            .find(|check| check.verifies == ["CLI-060"])
            .map(|check| check.statement)
            .expect("CLI-060 has a check");
        assert!(
            said.ends_with(&format!(
                "\nCLI-060 atomos key create: build it so that {rehearsal}"
            )),
            "{said}"
        );
        assert!(
            !said.contains('\t') && !said.contains("cli-gap"),
            "no row to add: {said}"
        );
    }

    /// Verifies: STD-UNI-09.
    #[test]
    fn the_grammar_departs_from_the_standard_exactly_where_the_gaps_list_says() {
        // Technique: model equality. Oracle: the gaps list, the schedule of
        // what the roadmap's blocks mend: a departure not on it is new and
        // refused, a row no departure needs is mended and goes.
        let departed = departures(&crate::command_line::command());
        let found: Vec<String> = departed.iter().map(ToString::to_string).collect();
        let listed = listed(
            &std::fs::read_to_string(GAPS).expect("ci/cli-standard-gaps.tsv is readable"),
            "cli-gap-",
        )
        .unwrap_or_else(|unlisted| panic!("{GAPS}: {}", atomos_error::said(&unlisted)));
        let unique: BTreeSet<&String> = listed.iter().collect();
        assert_eq!(unique.len(), listed.len(), "a departure listed twice");
        let new: Vec<&Departure> = departed
            .iter()
            .filter(|one| !listed.contains(&one.to_string()))
            .collect();
        let mended: Vec<&String> = listed.iter().filter(|one| !found.contains(one)).collect();
        assert!(new.is_empty(), "{}", refused(&new));
        assert!(
            mended.is_empty(),
            "rows of ci/cli-standard-gaps.tsv no departure needs any longer -- take them \
             out:\n{}",
            mended
                .iter()
                .map(|row| row.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
}
