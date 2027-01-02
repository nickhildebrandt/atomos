// SPDX-License-Identifier: Apache-2.0

//! The command-line standard, `docs/cli/standard.md` (decision 0285), held
//! to a program's tree in the model of `atomos-arguments`, atomos's one
//! reader of command lines: the checks every program that follows the
//! standard runs over its own tree in a test -- `cargo xtask` first, and
//! `atomos` once its tree is the model's too.
//!
//! What the book says once for every program is here: the verbs and their
//! meaning of change ([`VERBS`]), the vocabulary every name is made of
//! ([`WORDS`], [`ACRONYMS`], [`ABBREVIATIONS`]) and the common flags
//! ([`COMMON_FLAGS`]). What is a program's own -- its top-level verbs, its
//! nouns, the objects its operands name, its own words -- is its
//! [`Standard`], which it hands in beside its tree.
//!
//! Each [`Check`] says in its own definition which rules of the book it
//! verifies, by their identifiers (`CLI-<n>`), and its class (decision 0279,
//! draft, §2): positive, a property of every command, flag and operand of
//! the tree; construction, where the model cannot express the departure; or
//! a security invariant with its reason. Its tests prove it on trees that
//! break each rule it holds, by every departure it must find there and no
//! other, and on one tree that keeps them all. What a program's tree
//! departs from today is its `ci/<program>-standard-gaps.tsv`, a list that
//! only shrinks: its test holds [`departures`] equal to the list's rows
//! ([`listed`]), and says a departure no row names by [`refused`].
//!
//! ```
//! use atomos_arguments::{Command, Exit, Program};
//! use atomos_conformance::command_line::{
//!     ABBREVIATIONS, ACRONYMS, COMMON_FLAGS, Rehearsed, Standard, VERBS, WORDS, departures,
//! };
//!
//! static RENDER: Command = Command::named("render", "Render the pages");
//! static ROOT: Command = Command {
//!     commands: &[&RENDER],
//!     ..Command::named("site", "Build the website")
//! };
//! static OK: Exit = Exit { status: 0, meaning: "if OK" };
//! static USAGE: Exit = Exit { status: 2, meaning: "if the command line is wrong" };
//! static SITE: Program = Program { root: &ROOT, usage: 2, exits: &[&OK, &USAGE] };
//!
//! let standard = Standard {
//!     program: "site",
//!     top_level: &[],
//!     holding: &[],
//!     nouns: &[],
//!     verbs: &[VERBS],
//!     objects: &[],
//!     pairs: &[],
//!     words: &[WORDS],
//!     acronyms: ACRONYMS,
//!     abbreviations: ABBREVIATIONS,
//!     common_flags: COMMON_FLAGS,
//!     project: "CONFIG",
//!     rehearsed: Rehearsed::Changing,
//! };
//! let said: Vec<String> = departures(&SITE, &standard)
//!     .iter()
//!     .map(ToString::to_string)
//!     .collect();
//! // No top-level verb `render`, and it changes state without `--dry-run`;
//! // and the root lacks the common table's global flags.
//! assert!(said.contains(&"CLI-002 site render".to_owned()));
//! assert!(said.contains(&"CLI-060 site render".to_owned()));
//! assert!(said.contains(&"CLI-038 site --verbose".to_owned()));
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_arguments::{Arity, Command, Flag, Letter, Program, Reach, Repeat, Scope, Value};

/// The command lines of a program a page or a help text shows, read as a
/// shell reads them, for a test to hold them to the program's grammar
/// (CLI-071).
pub mod shown;

/// A verb of a closed list, and whether a command named by it changes
/// state -- the commands that must rehearse with `--dry-run` (CLI-060).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verb {
    /// The word.
    pub word: &'static str,
    /// Whether it changes state.
    pub changes: bool,
}

/// A flag of a common table (CLI-035, CLI-036, CLI-038): one meaning, one
/// spelling, wherever it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommonFlag {
    /// Its long name, without the dashes.
    pub long: &'static str,
    /// Its letter, where it has one.
    pub short: Option<u8>,
    /// The name of its argument, where it takes one.
    pub value: Option<&'static str>,
    /// Whether it is given once, at the top, for every command.
    pub global: bool,
}

/// A program's standard: the book's closed lists a program's tree is held
/// to, its own and the book's shared ones.
#[derive(Debug, Clone, Copy)]
pub struct Standard {
    /// The program's words as a person types them, the first word of every
    /// subject: `atomos`, `cargo xtask`.
    pub program: &'static str,
    /// The verbs that stand alone below the program (CLI-002).
    pub top_level: &'static [Verb],
    /// The top-level verbs that hold the things of the project they act on
    /// as commands beneath, each named by its noun -- `cargo xtask build
    /// manual`, `cargo xtask validate generated` -- and may run alone over
    /// the whole project (CLI-002): beneath one, a word is a noun of the
    /// list (CLI-003), and the verb is the top-level verb's.
    pub holding: &'static [&'static str],
    /// The nouns that group verbs below the program (CLI-003).
    pub nouns: &'static [&'static str],
    /// The verbs below a noun (CLI-010), as several lists: the book's
    /// [`VERBS`], and the rows a program argues for itself.
    pub verbs: &'static [&'static [Verb]],
    /// What an operand may name: the verb's object, by the name of its kind
    /// (CLI-020).
    pub objects: &'static [&'static str],
    /// The ordered pairs a verb may take as its two operands (CLI-021).
    pub pairs: &'static [[&'static str; 2]],
    /// The whole words every name is made of (CLI-004), as several lists:
    /// the book's [`WORDS`] and a program's own.
    pub words: &'static [&'static [&'static str]],
    /// The acronyms a name may hold as words (CLI-004).
    pub acronyms: &'static [&'static str],
    /// The abbreviations a name may hold (CLI-003, CLI-004).
    pub abbreviations: &'static [&'static str],
    /// The common flags (CLI-035, CLI-036, CLI-038): the book's
    /// [`COMMON_FLAGS`], or the rows of it a program has.
    pub common_flags: &'static [CommonFlag],
    /// The name of the value that is the project, which no operand and no
    /// other flag's argument names (CLI-022): `CONFIG` for `atomos`.
    pub project: &'static str,
    /// Which commands rehearse with `-n/--dry-run` (CLI-060).
    pub rehearsed: Rehearsed,
}

/// Which commands of a program take `-n/--dry-run` (CLI-060).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rehearsed {
    /// The book's: every command whose verb changes state, or is no verb
    /// of the lists.
    Changing,
    /// A command that acts beyond its project
    /// ([`atomos_arguments::Reach::Beyond`]), whatever its verb: what one
    /// writes within the project -- a checkout's files, which version
    /// control shows and undoes -- needs none (CLI-060 as amended for
    /// `cargo xtask`, 2026-12-29).
    Beyond,
}

/// The verbs below a noun (CLI-010), as the book's "Verbs" table has them:
/// every suite's, one vocabulary (CLI-171).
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
        word: "unset",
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
        word: "update",
        changes: true,
    },
    Verb {
        word: "write",
        changes: true,
    },
    Verb {
        word: "read",
        changes: false,
    },
    Verb {
        word: "render",
        changes: false,
    },
    Verb {
        word: "extract",
        changes: true,
    },
    Verb {
        word: "solve",
        changes: false,
    },
    Verb {
        word: "sign",
        changes: true,
    },
    Verb {
        word: "mount",
        changes: true,
    },
    Verb {
        word: "unmount",
        changes: true,
    },
    Verb {
        word: "eject",
        changes: true,
    },
    Verb {
        word: "measure",
        changes: false,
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

/// The whole words every name of a command and every long name of a flag
/// is made of (CLI-004), as the book's vocabulary has them, in the order of
/// the alphabet.
pub const WORDS: &[&str] = &[
    "accept",
    "add",
    "address",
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
    "escrow",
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
    "passphrase",
    "peer",
    "people",
    "plan",
    "planned",
    "pool",
    "port",
    "preshared",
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
    "render",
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
    "tunnel",
    "unbroken",
    "unlock",
    "update",
    "validate",
    "vault",
    "verbose",
    "verify",
    "version",
    "warn",
    "why",
    "wipe",
    "write",
    "yes",
];

/// The acronyms a name may hold as words, each as the configuration and the
/// API write it (CLI-004).
pub const ACRONYMS: &[&str] = &["dns", "json", "sha256", "ssh", "vpn"];

/// The abbreviations a name may hold: `admin` (CLI-003, the owner, Q-422)
/// and `doc`, the noun the owner kept for the project's document (Q-318,
/// reconciliation R-69).
pub const ABBREVIATIONS: &[&str] = &["admin", "doc"];

/// The common flags (CLI-035, CLI-036, CLI-038), as the book's table has
/// them: each with its one spelling; the letters here are the only ones.
pub const COMMON_FLAGS: &[CommonFlag] = &[
    CommonFlag {
        long: "verbose",
        short: Some(b'v'),
        value: None,
        global: true,
    },
    CommonFlag {
        long: "yes",
        short: Some(b'y'),
        value: Some("NAME"),
        global: true,
    },
    CommonFlag {
        long: "json",
        short: None,
        value: None,
        global: true,
    },
    CommonFlag {
        long: "dry-run",
        short: Some(b'n'),
        value: None,
        global: false,
    },
    CommonFlag {
        long: "project",
        short: Some(b'p'),
        value: Some("PATH"),
        global: false,
    },
    CommonFlag {
        long: "machine",
        short: Some(b'm'),
        value: Some("NAME"),
        global: false,
    },
    CommonFlag {
        long: "output",
        short: Some(b'o'),
        value: Some("PATH"),
        global: false,
    },
];

/// The words that name what is secret (CLI-030): a key is none, as a
/// public key is a flag's value by right (`admin add --key`).
const SECRETS: &[&str] = &["passphrase", "password", "secret", "token"];

/// The widest a command's summary may be (CLI-070).
const SUMMARY_COLUMNS: usize = 72;

/// The class of a check (decision 0279, draft, §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// States what the thing is, as a property of every command, flag and
    /// operand of the tree.
    Positive,
    /// The model cannot express the departure, for the reason given.
    Construction(&'static str),
    /// Holds a security invariant, for the reason given.
    Security(&'static str),
}

impl Class {
    /// The letter the book writes it with: `P`, `C` or `S`.
    #[must_use]
    pub const fn letter(self) -> char {
        match self {
            Self::Positive => 'P',
            Self::Construction(_) => 'C',
            Self::Security(_) => 'S',
        }
    }
}

/// One place where a program's tree departs from the standard.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Departure {
    /// The rule departed from: `CLI-022`.
    pub rule: &'static str,
    /// Where, the program's words first: a command's words (`cargo xtask
    /// component list`), a flag across the tree (`--keys`), a command's
    /// flag (`cargo xtask build --fresh`), or a command's operand (`cargo
    /// xtask test <FILE>`).
    pub subject: String,
}

impl fmt::Display for Departure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {}", self.rule, self.subject)
    }
}

/// A tree that breaks a check, and every departure the check must find in
/// it under the tests' standard, in order, each as `CLI-<n> <subject>`.
#[cfg(test)]
pub type Breaker = (&'static Program, &'static [&'static str]);

/// One check of a program's tree against the standard.
#[derive(Debug, Clone, Copy)]
pub struct Check {
    /// The rules it verifies, by their identifiers in the book: its trace
    /// (`Verifies:`, decision 0259).
    pub verifies: &'static [&'static str],
    /// Its class.
    pub class: Class,
    /// What it states of the tree, as a sentence.
    pub statement: &'static str,
    /// Every departure it finds in a program's tree, held to a standard.
    pub found: fn(&Program, &Standard) -> Vec<Departure>,
    /// The trees that break it, each with every departure it must find
    /// there, in order; together they break every rule it holds. A check of
    /// construction has none: the model cannot hold the departure.
    #[cfg(test)]
    pub breakers: &'static [Breaker],
}

/// Every check of the standard, in the order of the rules they hold.
pub const CHECKS: &[Check] = &[
    Check {
        verifies: &["CLI-001"],
        class: Class::Positive,
        statement: "a command is `<program> <verb>` or `<program> <noun> <verb>`, nothing deeper",
        found: deeper_than_two,
        #[cfg(test)]
        breakers: &[(
            &tests::fixtures::THREE_DEEP,
            &["CLI-001 atomos key rotate recovery"],
        )],
    },
    Check {
        verifies: &["CLI-002", "CLI-003", "CLI-010"],
        class: Class::Positive,
        statement: "every top-level verb, noun and verb is a word of the program's closed lists",
        found: outside_the_lists,
        #[cfg(test)]
        breakers: &[(
            &tests::fixtures::OFF_THE_LISTS,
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
        statement: "every name of a command and every long name is whole words of the \
                    vocabulary joined by single hyphens",
        found: misnamed,
        #[cfg(test)]
        breakers: &[(
            &tests::fixtures::MISNAMED,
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
        statement: "a command is hidden exactly where it is not for people, named `__`; the model \
                    hides no flag",
        found: hidden_outside_internal_commands,
        #[cfg(test)]
        breakers: &[(
            &tests::fixtures::HIDDEN_WRONGLY,
            &["CLI-006 atomos __sandbox", "CLI-006 atomos validate"],
        )],
    },
    Check {
        verifies: &["CLI-014"],
        class: Class::Positive,
        statement: "inverse verbs pair as `add`/`remove` and `rotate`/`retire`",
        found: unpaired,
        #[cfg(test)]
        breakers: &[(
            &tests::fixtures::UNPAIRED,
            &["CLI-014 atomos cache remove", "CLI-014 atomos key retire"],
        )],
    },
    Check {
        verifies: &["CLI-020", "CLI-021", "CLI-022"],
        class: Class::Positive,
        statement: "an operand is the verb's object, named for its kind; one, or two as a listed \
                    ordered pair, an optional or repeated one last; the project is no operand \
                    and no value but `--project`'s",
        found: operands_off_their_object,
        #[cfg(test)]
        breakers: &[(
            &tests::fixtures::OPERANDS_OFF_THEIR_OBJECT,
            &[
                "CLI-020 atomos test <FILE>",
                "CLI-021 atomos approve",
                "CLI-021 atomos init",
                "CLI-021 atomos install",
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
            &tests::fixtures::SECRET_AS_A_VALUE,
            &["CLI-030 --passphrase"],
        )],
    },
    Check {
        verifies: &["CLI-035", "CLI-036"],
        class: Class::Positive,
        statement: "a long name is one `static` flag wherever it is, spelled as the common \
                    table's row where it is one of them -- its letter, its argument's name and \
                    its scope -- and the only letters are the table's",
        found: flags_of_two_meanings,
        #[cfg(test)]
        breakers: &[
            (
                &tests::fixtures::FLAGS_OF_TWO_MEANINGS,
                &[
                    "CLI-035 --keys",
                    "CLI-035 --machine",
                    "CLI-035 --output",
                    "CLI-036 -c --cache",
                    "CLI-036 -f",
                ],
            ),
            (&tests::fixtures::SCOPE_OFF_THE_TABLE, &["CLI-035 --output"]),
        ],
    },
    Check {
        verifies: &["CLI-037"],
        class: Class::Positive,
        statement: "a flag is a switch or takes arguments: never a count; the model has no switch \
                    that unsets",
        found: counted,
        #[cfg(test)]
        breakers: &[(
            &tests::fixtures::COUNTED,
            &["CLI-037 --fresh", "CLI-037 -q"],
        )],
    },
    Check {
        verifies: &["CLI-038"],
        class: Class::Positive,
        statement: "the common table's global flags are given once, at the top, as the table has \
                    them, for every command -- a value only after `=` -- and nothing else is \
                    global, anywhere",
        found: globals_off_the_table,
        #[cfg(test)]
        breakers: &[
            (
                &tests::fixtures::GLOBAL_MISSING,
                &["CLI-038 atomos --cache", "CLI-038 atomos --json"],
            ),
            (
                &tests::fixtures::YES_WITH_A_BARE_VALUE,
                &["CLI-038 atomos --yes"],
            ),
            (
                &tests::fixtures::GLOBAL_ON_A_NOUN,
                &["CLI-038 atomos vault --cache"],
            ),
        ],
    },
    Check {
        verifies: &["CLI-060"],
        class: Class::Positive,
        statement: "every command whose verb changes state, or is no verb of the lists -- or, \
                    where the program's standard says so, every command that acts beyond its \
                    project -- takes `-n/--dry-run`",
        found: changing_without_rehearsal,
        #[cfg(test)]
        breakers: &[(
            &tests::fixtures::CHANGING_WITHOUT_DRY_RUN,
            &["CLI-060 atomos cache collect", "CLI-060 atomos install"],
        )],
    },
    Check {
        verifies: &["CLI-070"],
        class: Class::Positive,
        statement: "every command says what it does in one line of at most 72 columns, \
                    capitalised, with no full stop, and every flag and operand has help",
        found: unhelpful,
        #[cfg(test)]
        breakers: &[(
            &tests::fixtures::UNHELPFUL,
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
        class: Class::Construction(
            "the model has no alias, and the reader matches a command's word whole",
        ),
        statement: "a command and a flag have one name and no alias, and a command is named \
                    whole -- a long name's prefix is GNU's, and the reader takes it",
        found: aliased_or_inferred,
        #[cfg(test)]
        breakers: &[],
    },
];

/// Every departure of `program`'s tree from `standard`, by every check,
/// each once, in order.
#[must_use]
pub fn departures(program: &Program, standard: &Standard) -> Vec<Departure> {
    let found: BTreeSet<Departure> = CHECKS
        .iter()
        .flat_map(|check| (check.found)(program, standard))
        .collect();
    found.into_iter().collect()
}

/// The columns a gaps list declares: its rows' identifier, departure,
/// decision and why, a debt's `until:` and `row:` before the why.
const GAPS_COLUMNS: [&str; 4] = ["id", "departure", "decision", "why"];

atomos_error::error! {
    /// Why a gaps list could not be read as one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unlisted {
        /// Its header declares no columns, or others than a gaps list's.
        #[error("the list does not declare a gaps list's columns")]
        Undeclared(#[source] atomos_tsv::Undeclared),
        /// A line that is no row of it.
        #[error("line {line} is no row of the list")]
        Misread {
            /// The line, from one.
            line: usize,
            /// Why.
            #[source]
            why: atomos_tsv::list::Misread,
        },
        /// A row that is no debt.
        #[error(
            "line {0} is a debt: write its last day and the roadmap row that mends it before its why"
        )]
        Undated(usize),
        /// An identifier not of the list's form, or another row's.
        #[error("line {line}: a row's identifier is `{prefix}<nnn>`, its own, not `{id}`")]
        Identifier {
            /// The line, from one.
            line: usize,
            /// What every identifier of the list begins with.
            prefix: String,
            /// The identifier.
            id: String,
        },
    }
}

/// The departures a gaps list's rows name, each as its row's second
/// column says it (`CLI-022 atomos vault set`): the list is a
/// `ci/*-standard-gaps.tsv`, read as its header declares it, each row a
/// debt -- its last day and the roadmap row that mends it -- and its own
/// identifier, `prefix` and three digits.
///
/// # Errors
///
/// [`Unlisted`]: the header, a line, a row that is no debt, or an
/// identifier, named.
pub fn listed(text: &str, prefix: &str) -> Result<Vec<String>, Unlisted> {
    let declaration =
        atomos_tsv::list::declaration(text, &GAPS_COLUMNS).map_err(Unlisted::Undeclared)?;
    let (rows, misread) = atomos_tsv::list::rows(text, &declaration);
    if let Some((line, why)) = misread.into_iter().next() {
        return Err(Unlisted::Misread { line, why });
    }
    let mut identifiers = BTreeSet::new();
    let mut departures = Vec::with_capacity(rows.len());
    for row in &rows {
        if row.until.is_none() || row.ended_by.is_none() {
            return Err(Unlisted::Undated(row.line));
        }
        let mut named = row.named();
        let id = named.next().unwrap_or_default();
        let numbered = id.strip_prefix(prefix).is_some_and(|number| {
            number.len() == 3 && number.bytes().all(|digit| digit.is_ascii_digit())
        });
        if !numbered || !identifiers.insert(id) {
            return Err(Unlisted::Identifier {
                line: row.line,
                prefix: prefix.to_owned(),
                id: id.to_owned(),
            });
        }
        departures.push(named.next().unwrap_or_default().to_owned());
    }
    Ok(departures)
}

/// The rows of the book's table whose header line begins with `header`
/// (`| Verb |`): each row's cells, the backticks taken off; none where the
/// book has no such table. The one reading of docs/cli/standard.md's
/// tables, for every program's checks (atomos-cli's and cargo xtask's).
#[must_use]
pub fn table(book: &str, header: &str) -> Option<Vec<Vec<String>>> {
    let mut lines = book.lines().skip_while(|line| !line.starts_with(header));
    lines.next()?;
    Some(
        lines
            .skip(1)
            .take_while(|line| line.starts_with('|'))
            .map(|line| {
                line.trim_matches('|')
                    .split(" | ")
                    .map(|cell| cell.trim().trim_matches('`').to_owned())
                    .collect()
            })
            .collect(),
    )
}

atomos_error::error! {
    /// Why the book could not be read as its rules.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// An identifier the book gives twice: one names one rule.
        #[error("{0} is the book's twice: an identifier names one rule")]
        Twice(String),
    }
}

/// The rules of the book: every row of a table whose first cell is a
/// rule's identifier (`| CLI-`), with its last cell, the check's.
///
/// # Errors
///
/// [`Error::Twice`]: an identifier the book gives twice.
pub fn rules(book: &str) -> Result<BTreeMap<String, String>, Error> {
    let mut found = BTreeMap::new();
    for line in book.lines().filter(|line| line.starts_with("| CLI-")) {
        let cells: Vec<&str> = line.trim_matches('|').split(" | ").map(str::trim).collect();
        let identifier = cells.first().copied().unwrap_or_default();
        let check = cells.last().copied().unwrap_or_default().to_owned();
        if found.insert(identifier.to_owned(), check).is_some() {
            return Err(Error::Twice(identifier.to_owned()));
        }
    }
    Ok(found)
}

/// What a test says of departures its gaps list does not name: each by its
/// rule, its subject and what to build, from the statement of the check that
/// finds it -- never a row to add, as the list only shrinks and no row is
/// added after it is created (Q-501), its debts held by decision 0279's debt
/// table.
#[must_use]
pub fn refused(new: &[&Departure]) -> String {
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
        "the command line departs from docs/cli/standard.md where its gaps list names no debt \
         -- mend the tree; the list only shrinks, no row is added after it is created (Q-501), \
         and its debts are decision 0279's debt table's (standardsdebt):\n{}",
        each.join("\n")
    )
}

/// One command of a tree, with its words below the root and the global
/// flags of the commands above it.
struct Node {
    /// `["vault", "set"]`; none for the root.
    words: Vec<&'static str>,
    /// The command.
    command: &'static Command,
    /// The flags a command above it declared global, which it takes too.
    inherited: Vec<&'static Flag>,
}

impl Node {
    /// Its words as a subject, the program's first: `cargo xtask vault set`.
    fn path(&self, standard: &Standard) -> String {
        std::iter::once(standard.program)
            .chain(self.words.iter().copied())
            .collect::<Vec<&str>>()
            .join(" ")
    }

    /// Whether it is no command for people, named `__` (CLI-006), or below
    /// one.
    fn internal(&self) -> bool {
        self.words.iter().any(|word| word.starts_with("__"))
    }

    /// Whether it is a thing a top-level verb holds, right beneath it
    /// ([`Standard::holding`]).
    fn held(&self, standard: &Standard) -> bool {
        self.words.len() == 2
            && self
                .words
                .first()
                .is_some_and(|verb| standard.holding.contains(verb))
    }

    /// Its own word; none for the root.
    fn word(&self) -> Option<&'static str> {
        self.words.last().copied()
    }

    /// Whether it is a leaf: a command with no commands beneath it.
    fn leaf(&self) -> bool {
        self.command.commands.is_empty()
    }
}

/// Every command of `program`'s tree, the root first, each below its
/// parent, in the order of their words.
fn nodes(program: &Program) -> Vec<Node> {
    let mut found = Vec::new();
    let mut waiting = vec![Node {
        words: Vec::new(),
        command: program.root,
        inherited: Vec::new(),
    }];
    while let Some(node) = waiting.pop() {
        let mut inherited = node.inherited.clone();
        inherited.extend(
            node.command
                .flags
                .iter()
                .filter(|flag| flag.scope == Scope::Global),
        );
        for beneath in node.command.commands {
            let mut words = node.words.clone();
            words.push(beneath.name);
            waiting.push(Node {
                words,
                command: beneath,
                inherited: inherited.clone(),
            });
        }
        found.push(node);
    }
    found.sort_by(|one, two| one.words.cmp(&two.words));
    found
}

/// The departures `rule` finds at `subjects`.
fn at(rule: &'static str, subjects: impl IntoIterator<Item = String>) -> Vec<Departure> {
    subjects
        .into_iter()
        .map(|subject| Departure { rule, subject })
        .collect()
}

/// CLI-001: a command more than two words below the program.
fn deeper_than_two(program: &Program, standard: &Standard) -> Vec<Departure> {
    at(
        "CLI-001",
        nodes(program)
            .iter()
            .filter(|node| node.words.len() > 2)
            .map(|node| node.path(standard)),
    )
}

/// CLI-002, CLI-003, CLI-010: a top-level verb, a noun or a verb that the
/// program's lists do not have; a command not for people is none of them.
fn outside_the_lists(program: &Program, standard: &Standard) -> Vec<Departure> {
    let mut found = Vec::new();
    for node in nodes(program).iter().filter(|node| !node.internal()) {
        let word = node.word().unwrap_or_default();
        let top_level = |word: &str| standard.top_level.iter().any(|verb| verb.word == word);
        let (rule, listed) = match (node.words.len(), node.leaf()) {
            (1, true) => ("CLI-002", top_level(word)),
            (1, false) if standard.holding.contains(&word) => ("CLI-002", top_level(word)),
            (1, false) => ("CLI-003", standard.nouns.contains(&word)),
            (2, _) if node.held(standard) => ("CLI-003", standard.nouns.contains(&word)),
            (2, _) => (
                "CLI-010",
                standard
                    .verbs
                    .iter()
                    .copied()
                    .flatten()
                    .any(|verb| verb.word == word),
            ),
            _ => continue,
        };
        if !listed {
            found.push(Departure {
                rule,
                subject: node.path(standard),
            });
        }
    }
    found
}

/// Whether `name` is words of the vocabulary joined by single hyphens
/// (CLI-004): every word of the book's vocabulary is lower-case ASCII, so
/// the name's form is held with its words.
fn named_whole(name: &str, standard: &Standard) -> bool {
    name.split('-').all(|word| {
        standard.words.iter().any(|words| words.contains(&word))
            || standard.acronyms.contains(&word)
            || standard.abbreviations.contains(&word)
    })
}

/// CLI-004: a command's word, its `__` aside, or a long name not made of
/// the vocabulary's words.
fn misnamed(program: &Program, standard: &Standard) -> Vec<Departure> {
    let mut found = BTreeSet::new();
    for node in nodes(program) {
        if let Some(word) = node.word()
            && !named_whole(word.trim_start_matches("__"), standard)
        {
            found.insert(node.path(standard));
        }
        for long in node.command.flags.iter().filter_map(|flag| flag.long) {
            if !named_whole(long, standard) {
                found.insert(format!("--{long}"));
            }
        }
    }
    at("CLI-004", found)
}

/// CLI-006: a command hidden that is for people, or one for nobody shown.
/// The model has no hidden flag.
fn hidden_outside_internal_commands(program: &Program, standard: &Standard) -> Vec<Departure> {
    at(
        "CLI-006",
        nodes(program)
            .iter()
            .filter(|node| {
                node.word()
                    .is_some_and(|word| node.command.shown == word.starts_with("__"))
            })
            .map(|node| node.path(standard)),
    )
}

/// CLI-014: a noun whose verbs take away what none of them puts in.
fn unpaired(program: &Program, standard: &Standard) -> Vec<Departure> {
    let mut found = Vec::new();
    for node in nodes(program)
        .iter()
        .filter(|node| node.words.len() == 1 && !node.leaf())
    {
        let verbs: BTreeSet<&str> = node.command.commands.iter().map(|verb| verb.name).collect();
        for (verb, inverse) in [("remove", "add"), ("retire", "rotate")] {
            if verbs.contains(verb) && !verbs.contains(inverse) {
                found.push(Departure {
                    rule: "CLI-014",
                    subject: format!("{} {verb}", node.path(standard)),
                });
            }
        }
    }
    found
}

/// CLI-020, CLI-021, CLI-022: an operand that is not the verb's object; two
/// that are no ordered pair, more than two, or an optional or repeated one
/// before another; the project as an operand or the argument of a flag.
/// A command not for people is held to none of them.
fn operands_off_their_object(program: &Program, standard: &Standard) -> Vec<Departure> {
    let mut found = BTreeSet::new();
    for node in nodes(program).iter().filter(|node| !node.internal()) {
        let operands = node.command.operands;
        let objects: Vec<&str> = operands
            .iter()
            .map(|operand| operand.argument.name)
            .filter(|name| *name != standard.project)
            .collect();
        let counted =
            objects.len() < 2 || standard.pairs.iter().any(|pair| objects[..] == pair[..]);
        let last = operands
            .iter()
            .rev()
            .skip(1)
            .all(|operand| operand.arity == Arity::One);
        if !(counted && last) {
            found.insert(Departure {
                rule: "CLI-021",
                subject: node.path(standard),
            });
        }
        let project = operands
            .iter()
            .map(|operand| operand.argument.name)
            .chain(
                node.command
                    .flags
                    .iter()
                    .filter_map(|flag| flag.argument())
                    .map(|argument| argument.name),
            )
            .any(|name| name == standard.project);
        if project {
            found.insert(Departure {
                rule: "CLI-022",
                subject: node.path(standard),
            });
        }
        for name in objects
            .iter()
            .filter(|name| !standard.objects.contains(name))
        {
            found.insert(Departure {
                rule: "CLI-020",
                subject: format!("{} <{name}>", node.path(standard)),
            });
        }
    }
    found.into_iter().collect()
}

/// CLI-030: a flag that takes an argument and names a secret, other than the
/// secret's file.
fn secrets_as_values(program: &Program, _standard: &Standard) -> Vec<Departure> {
    let mut found = BTreeSet::new();
    for node in nodes(program) {
        // A flag of a letter alone names nothing, a secret neither.
        for long in node
            .command
            .flags
            .iter()
            .filter(|flag| flag.argument().is_some())
            .filter_map(|flag| flag.long)
        {
            let words: Vec<&str> = long.split('-').collect();
            if words.iter().any(|word| SECRETS.contains(word)) && words.last() != Some(&"file") {
                found.insert(format!("--{long}"));
            }
        }
    }
    at("CLI-030", found)
}

/// The common table's row of `long`.
fn common<'a>(standard: &'a Standard, long: &str) -> Option<&'a CommonFlag> {
    standard.common_flags.iter().find(|row| row.long == long)
}

/// Whether `flag` is spelled as the common table's `row` spells it: its
/// letter, its argument's name and its scope.
fn as_the_table_has_it(flag: &Flag, row: &CommonFlag) -> bool {
    flag.short.map(Letter::byte) == row.short
        && flag.argument().map(|argument| argument.name) == row.value
        && (flag.scope == Scope::Global) == row.global
}

/// CLI-035, CLI-036: a long name of two flags, a common flag spelled
/// otherwise than its row, a letter the table does not have.
fn flags_of_two_meanings(program: &Program, standard: &Standard) -> Vec<Departure> {
    let mut by_long: BTreeMap<&str, Vec<&'static Flag>> = BTreeMap::new();
    let mut found = BTreeSet::new();
    for node in nodes(program) {
        for flag in node.command.flags.iter().copied() {
            if let Some(letter) = flag.short
                && flag
                    .long
                    .and_then(|long| common(standard, long))
                    .is_none_or(|row| row.short != Some(letter.byte()))
            {
                let letter = char::from(letter);
                found.insert(Departure {
                    rule: "CLI-036",
                    subject: flag.long.map_or_else(
                        || format!("-{letter}"),
                        |long| format!("-{letter} --{long}"),
                    ),
                });
            }
            let Some(long) = flag.long else {
                continue;
            };
            let flags = by_long.entry(long).or_default();
            if !flags.iter().any(|seen| std::ptr::eq(*seen, flag)) {
                flags.push(flag);
            }
            if common(standard, long).is_some_and(|row| !as_the_table_has_it(flag, row)) {
                found.insert(Departure {
                    rule: "CLI-035",
                    subject: format!("--{long}"),
                });
            }
        }
    }
    for (long, flags) in by_long {
        if flags.len() > 1 {
            found.insert(Departure {
                rule: "CLI-035",
                subject: format!("--{long}"),
            });
        }
    }
    found.into_iter().collect()
}

/// CLI-037: a switch given again to count. A switch that unsets is no flag
/// the model can declare.
fn counted(program: &Program, _standard: &Standard) -> Vec<Departure> {
    let mut found = BTreeSet::new();
    for node in nodes(program) {
        for flag in node
            .command
            .flags
            .iter()
            .filter(|flag| matches!(flag.value, Value::Absent) && flag.repeat == Repeat::Append)
        {
            found.insert(flag.spelled());
        }
    }
    at("CLI-037", found)
}

/// CLI-038: a global flag of the table not at the top as the table has it,
/// one with a value that takes it otherwise than after `=` (`--yes=<NAME>`,
/// decision 0133), or any other global flag, at the top or below it.
fn globals_off_the_table(program: &Program, standard: &Standard) -> Vec<Departure> {
    let every = nodes(program);
    let mut found = Vec::new();
    for top in every.iter().take(1) {
        for row in standard.common_flags.iter().filter(|row| row.global) {
            let held = top
                .command
                .flags
                .iter()
                .find(|flag| flag.long == Some(row.long))
                .is_some_and(|flag| {
                    as_the_table_has_it(flag, row)
                        && (row.value.is_none() || matches!(flag.value, Value::Optional(_)))
                });
            if !held {
                found.push(Departure {
                    rule: "CLI-038",
                    subject: format!("{} --{}", top.path(standard), row.long),
                });
            }
        }
    }
    for node in &every {
        for flag in node
            .command
            .flags
            .iter()
            .filter(|flag| flag.scope == Scope::Global)
        {
            let tabled = node.words.is_empty()
                && flag
                    .long
                    .and_then(|long| common(standard, long))
                    .is_some_and(|row| row.global);
            if !tabled {
                found.push(Departure {
                    rule: "CLI-038",
                    subject: format!("{} {}", node.path(standard), flag.spelled()),
                });
            }
        }
    }
    found
}

/// The verb of `node` as the program's lists have it, where they do: a
/// top-level verb right below the root, or above the thing it holds; a
/// verb below a noun.
fn verb_of<'a>(node: &Node, standard: &'a Standard) -> Option<&'a Verb> {
    let word = node.word()?;
    if node.words.len() == 1 || node.held(standard) {
        let verb = node.words.first()?;
        standard
            .top_level
            .iter()
            .find(|listed| listed.word == *verb)
    } else {
        standard
            .verbs
            .iter()
            .copied()
            .flatten()
            .find(|verb| verb.word == word)
    }
}

/// CLI-060: a command that must rehearse, as the standard says which
/// ([`Rehearsed`]) -- whose verb changes state, or is none of the lists'; or
/// that acts beyond its project -- without `--dry-run` of its own or from a
/// command above: a leaf, or a command that also runs alone where none
/// beneath it is named. The root is the program, and no verb.
fn changing_without_rehearsal(program: &Program, standard: &Standard) -> Vec<Departure> {
    at(
        "CLI-060",
        nodes(program)
            .iter()
            .filter(|node| {
                !node.words.is_empty() && !node.internal() && (node.leaf() || node.command.alone)
            })
            .filter(|node| match standard.rehearsed {
                Rehearsed::Changing => verb_of(node, standard).is_none_or(|verb| verb.changes),
                Rehearsed::Beyond => node.command.reach == Reach::Beyond,
            })
            .filter(|node| {
                !node
                    .command
                    .flags
                    .iter()
                    .chain(&node.inherited)
                    .any(|flag| flag.long == Some("dry-run"))
            })
            .map(|node| node.path(standard)),
    )
}

/// Whether `summary` is a command's line as the standard has it.
fn says_what_it_does(summary: &str) -> bool {
    summary.len() <= SUMMARY_COLUMNS
        && !summary.contains('\n')
        && summary.starts_with(|letter: char| letter.is_ascii_uppercase())
        && !summary.ends_with('.')
}

/// CLI-070: a command people see without its line, or with one of another
/// form; a flag or an operand of it without help.
fn unhelpful(program: &Program, standard: &Standard) -> Vec<Departure> {
    let mut found = Vec::new();
    for node in nodes(program)
        .iter()
        .filter(|node| !node.internal() && node.command.shown)
    {
        let path = node.path(standard);
        if !says_what_it_does(node.command.summary) {
            found.push(Departure {
                rule: "CLI-070",
                subject: path.clone(),
            });
        }
        for flag in node
            .command
            .flags
            .iter()
            .filter(|flag| flag.help.trim().is_empty())
        {
            found.push(Departure {
                rule: "CLI-070",
                subject: format!("{path} {}", flag.spelled()),
            });
        }
        for operand in node
            .command
            .operands
            .iter()
            .filter(|operand| operand.help.trim().is_empty())
        {
            found.push(Departure {
                rule: "CLI-070",
                subject: format!("{path} <{}>", operand.argument.name),
            });
        }
    }
    found
}

/// CLI-082: an alias, or a command taken by a prefix of its word. The model
/// declares no alias, and the reader takes a command's word only whole:
/// there is nothing to find.
fn aliased_or_inferred(_program: &Program, _standard: &Standard) -> Vec<Departure> {
    Vec::new()
}

#[cfg(test)]
mod tests;
