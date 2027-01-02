// SPDX-License-Identifier: MIT OR Apache-2.0

//! The grammar as data: every command, flag and operand a program takes,
//! declared once as `static` items, which the reader, the help, the
//! completion and the surface all read. Nothing is built when the program
//! starts: the tree is in the program's read-only data, and a flag several
//! commands take is one item they all name, compared by identity.

use std::ffi::OsStr;

use atomos_error::{Page, Reference};

use crate::scan::{Letter, Order};
use crate::value::{Choice, FromArgument, Unreadable};

/// A program's command line: its tree, the exit status of a usage error
/// and the table of every exit status it gives.
#[derive(Debug)]
pub struct Program {
    /// The root of the tree; its name is the program's.
    pub root: &'static Command,
    /// The status a refused command line exits with (2 for `atomos`, as
    /// CLI-050 says; a GNU command's own, as `cp`'s 1).
    pub usage: u8,
    /// Every exit status the program gives, each once, with its meaning.
    pub exits: &'static [&'static Exit],
}

/// A command: the program itself, or a command beneath it.
#[derive(Debug)]
pub struct Command {
    /// The word that names it (the program's name at the root).
    pub name: &'static str,
    /// What it does, one line, for the list of commands and the help.
    pub summary: &'static str,
    /// What the help says beneath the summary; may be empty.
    pub description: &'static str,
    /// Its flags, the global ones of a command above it left out.
    pub flags: &'static [&'static Flag],
    /// Its operands, in order.
    pub operands: &'static [Operand],
    /// The commands beneath it: where there are any, its first operand
    /// names one, and it takes no operand of its own.
    pub commands: &'static [&'static Command],
    /// What its flags say of each other.
    pub relations: &'static [Relation],
    /// How it is used, each a command line a person types.
    pub examples: &'static [Example],
    /// The exit statuses it gives, from its program's table.
    pub exits: &'static [&'static Exit],
    /// How its options and operands mix.
    pub order: Order,
    /// Whether people see it in the list of commands, the help and the
    /// completion: a command not for people begins with `__` and is not.
    pub shown: bool,
    /// Whether a command with commands beneath runs where none of them is
    /// named, as `git stash` does: its own flags are then read as a leaf's,
    /// and a command named beneath it refuses them, as that command does not
    /// take them. A command with no command beneath runs always.
    pub alone: bool,
    /// Where it acts: within its project alone, or beyond it -- what a
    /// rehearsal stands in for where a program's standard asks one only of
    /// a command that reaches beyond (CLI-060 as `cargo xtask` holds it).
    pub reach: Reach,
    /// The heading it is listed under among the commands of the level
    /// above, named for the job: where one command of a level has a group,
    /// every command people see there has one, and the help lists the groups
    /// in the order their first command is declared.
    pub group: Option<&'static Group>,
    /// What its help rests on -- the decisions, questions and rows behind
    /// it -- which its help sentence says in words and never names: a
    /// developer's reference may show it, `--help` never does.
    pub source: &'static [Reference],
    /// How what it does is confirmed, where the model says it
    /// (CLI-056): today the tier of a command that reads the name of what
    /// it destroys; a command with none says nothing of its tier.
    pub tier: Option<Tier>,
    /// The manual's pages its help sends a person to, which the help names
    /// by their titles, never by a description of them.
    pub see: &'static [Page],
    /// The web address of its own page, which its help ends with, after its
    /// examples: the address the program gives it.
    pub address: Option<&'static str>,
}

/// A heading of a level's list of commands, named for the job its
/// commands do together (`Start`, `Build and test`): one `static` item
/// every command of the group names.
#[derive(Debug, PartialEq, Eq)]
pub struct Group {
    /// The heading, a phrase beginning with a capital and with no full
    /// stop.
    pub name: &'static str,
}

/// How a command's act is confirmed (CLI-056): the tiers the model
/// declares. 26-clicontract adds the two tiers before it, T0 and T1, to
/// this same type.
#[derive(Debug, Clone, Copy)]
pub enum Tier {
    /// T2: what cannot be undone, confirmed by the name of what is lost --
    /// typed at the question, or given to the flag `by` in its word where
    /// nobody is there (`--yes=sdc`) -- a name of `kind`.
    Named {
        /// The flag that takes the name in its word.
        by: &'static Flag,
        /// What the name names.
        kind: Kind,
    },
}

/// Where a command acts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// Within its project alone, or nowhere: the files of its checkout,
    /// which version control shows and undoes, and what is built from
    /// them.
    Project,
    /// Beyond its project: a machine, a schedule, the host's control
    /// groups, a release's place, a record a download replaces.
    Beyond,
}

/// A named option: its letter, its long name, or both.
#[derive(Debug)]
pub struct Flag {
    /// Its letter, after `-`.
    pub short: Option<Letter>,
    /// Its long name, after `--`.
    pub long: Option<&'static str>,
    /// What it takes.
    pub value: Value,
    /// What it does, for the help.
    pub help: &'static str,
    /// Whether the commands beneath the one declaring it take it too.
    pub scope: Scope,
    /// Whether a prefix of its long name names it.
    pub abbreviation: Abbreviation,
    /// What giving it again means.
    pub repeat: Repeat,
    /// Where the help lists it.
    pub heading: Heading,
    /// The variable of the environment that stands for it where it is not
    /// given: the flag over the variable, the variable over the default.
    pub variable: Option<&'static str>,
    /// Its argument where neither it nor its variable is given.
    pub default: Option<&'static str>,
    /// What it does in full, where its one line of [`Flag::help`] does not
    /// say it all: the help writes it beneath that line on the page of the
    /// command that declares the flag, and the commands beneath a global
    /// flag show its one line alone.
    pub description: &'static str,
    /// What its help rests on, as [`Command::source`].
    pub source: &'static [Reference],
}

/// What a flag takes.
#[derive(Debug)]
pub enum Value {
    /// Nothing: a switch.
    Absent,
    /// An argument, always: in its word or the next.
    Required(Argument),
    /// An argument in its word only (`--yes[=NAME]`, `-c[ARG]`).
    Optional(Argument),
}

/// An argument of a flag, or an operand: its name in the help, what it is,
/// and the reading of its type that checks it where it stands.
#[derive(Debug)]
pub struct Argument {
    /// The name the help and the usage line show, in capitals: a flag's
    /// value is named by its kind ([`Kind::placeholder`], [`Argument::of`]),
    /// or a choice by its own name; an operand by the object it is.
    pub name: &'static str,
    /// What it is, for the help, the completion and the surface.
    pub kind: Kind,
    /// Whether a word is one: the reading of the type the program takes it
    /// as ([`FromArgument`]), its value left.
    pub check: fn(&OsStr) -> Result<(), Unreadable>,
}

/// What an argument is: a closed list, each kind with the one name a
/// flag's value is shown by (`CLI-<assigned at intake: value kinds>`;
/// clarity round 6, H6), so that `--cache <DIRECTORY>` says what is given
/// where `--cache <CACHE>` said nothing. A value's type declares its kind
/// with its reading ([`FromArgument::KIND`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A file, which is read or written whole: `FILE`.
    File,
    /// A directory: `DIRECTORY`.
    Directory,
    /// A path that may name a file or a directory: `PATH`.
    Path,
    /// A name of the program's own objects, which the program completes
    /// from its own state (a machine, an administrator): `NAME`.
    Name(&'static str),
    /// A size, its unit written after the number (`4GiB`): `SIZE`.
    Size,
    /// How long, its unit written after the number (`30s`, `5min`):
    /// `DURATION`.
    Duration,
    /// A moment in time: `MOMENT`.
    Moment,
    /// Any text: `TEXT`.
    Text,
    /// A host, by its name or its address: `HOST`.
    Host,
    /// How many, a bare whole number: `COUNT`.
    Count,
    /// A whole number that counts nothing -- an identifier, a level, a
    /// port: `NUMBER`.
    Number,
    /// A SHA-256 digest, in hexadecimal: `SHA256`.
    Sha256,
    /// One of a closed list of values, each named by one word or by several
    /// that mean the same (`always`, `yes`, `force`), the first its whole
    /// form; a word is taken by any prefix that names one value alone
    /// (gnulib's `argmatch`). It is shown by its argument's own name.
    Choice(&'static [&'static [&'static str]]),
    /// Two values of their kinds joined by a separator: `NAME=DURATION`.
    Pair(&'static Pair),
}

/// Two values of their own kinds joined by a separator, as one argument
/// (`NAME=DURATION`, `STAGE/NAME`): a typed pair of the closed list.
#[derive(Debug, PartialEq, Eq)]
pub struct Pair {
    /// The kind of the value before the separator.
    pub first: Kind,
    /// The separator, a byte of visible ASCII.
    pub separator: u8,
    /// The kind of the value after it.
    pub second: Kind,
    /// How the pair is shown: the kinds' names and the separator.
    pub name: &'static str,
}

impl Kind {
    /// The name a value of this kind is shown by, in capitals; a choice's
    /// is its argument's own name, and has none here.
    #[must_use]
    pub const fn placeholder(&self) -> &'static str {
        match self {
            Self::File => "FILE",
            Self::Directory => "DIRECTORY",
            Self::Path => "PATH",
            Self::Name(_) => "NAME",
            Self::Size => "SIZE",
            Self::Duration => "DURATION",
            Self::Moment => "MOMENT",
            Self::Text => "TEXT",
            Self::Host => "HOST",
            Self::Count => "COUNT",
            Self::Number => "NUMBER",
            Self::Sha256 => "SHA256",
            Self::Choice(_) => "",
            Self::Pair(pair) => pair.name,
        }
    }
}

impl Pair {
    /// The pair of a value of `first` and one of `second`, `separator`
    /// between them: shown by the kinds' names and the separator.
    ///
    /// # Panics
    ///
    /// Where either kind is a choice or a pair, or the separator is no
    /// visible ASCII: when the item is built, for a `static`.
    #[must_use]
    pub const fn new(first: Kind, separator: u8, second: Kind, name: &'static str) -> Self {
        assert!(
            !matches!(first, Kind::Choice(_) | Kind::Pair(_))
                && !matches!(second, Kind::Choice(_) | Kind::Pair(_)),
            "a pair joins two kinds of single values"
        );
        assert!(
            separator.is_ascii_graphic(),
            "a pair's separator is visible ASCII"
        );
        let (one, other) = (
            first.placeholder().as_bytes(),
            second.placeholder().as_bytes(),
        );
        let shown = name.as_bytes();
        assert!(
            shown.len() == one.len() + 1 + other.len(),
            "a pair is shown by its kinds' names and its separator"
        );
        let mut at = 0;
        while at < shown.len() {
            let wanted = if at < one.len() {
                one[at]
            } else if at == one.len() {
                separator
            } else {
                other[at - one.len() - 1]
            };
            assert!(
                shown[at] == wanted,
                "a pair is shown by its kinds' names and its separator"
            );
            at += 1;
        }
        Self {
            first,
            separator,
            second,
            name,
        }
    }
}

/// Whether a flag reaches the commands beneath.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// The command declaring it alone.
    Local,
    /// That command and every command beneath it, before or after their
    /// words.
    Global,
}

/// Whether a prefix names a flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Abbreviation {
    /// Any prefix that names it alone, as `getopt_long` takes every long
    /// option.
    Prefix,
    /// Its whole name only: a flag that confirms an irreversible act or
    /// lifts a safeguard, as GNU's `rm` takes `--no-preserve-root`.
    Whole,
}

/// What giving a flag again means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Repeat {
    /// The last one given counts, as in every GNU program.
    Last,
    /// Each one adds its argument to a list.
    Append,
}

/// Where the help lists a flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heading {
    /// Among the options.
    Options,
    /// Under "Development options": for developing the program, not for
    /// using it (CLI-075).
    Development,
}

/// An operand.
#[derive(Debug)]
pub struct Operand {
    /// Its name, kind and check.
    pub argument: Argument,
    /// How many words it takes.
    pub arity: Arity,
    /// What it is, for the help.
    pub help: &'static str,
}

/// How many words an operand takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arity {
    /// Exactly one.
    One,
    /// None or one.
    Optional,
    /// None or more.
    Any,
    /// One or more.
    Some,
}

/// What two or more flags say of each other.
#[derive(Debug)]
pub enum Relation {
    /// Never both.
    Conflicts(&'static Flag, &'static Flag),
    /// The first only with the second.
    Requires(&'static Flag, &'static Flag),
    /// At least one of these; one alone must be given.
    AtLeastOne(&'static [&'static Flag]),
}

/// A command line that shows how a command is used.
#[derive(Debug)]
pub struct Example {
    /// What a person types, the program's name first.
    pub line: &'static str,
    /// What it does.
    pub says: &'static str,
}

/// An exit status and what it means.
#[derive(Debug)]
pub struct Exit {
    /// The status.
    pub status: u8,
    /// What it means, as the help's "Exit status:" says it.
    pub meaning: &'static str,
}

impl Command {
    /// A command with nothing yet: the start of a `static` declaration,
    /// completed with `..Command::named(...)`.
    #[must_use]
    pub const fn named(name: &'static str, summary: &'static str) -> Self {
        Self {
            name,
            summary,
            description: "",
            flags: &[],
            operands: &[],
            commands: &[],
            relations: &[],
            examples: &[],
            exits: &[],
            order: Order::Permute,
            shown: true,
            alone: false,
            reach: Reach::Project,
            group: None,
            source: &[],
            tier: None,
            see: &[],
            address: None,
        }
    }
}

impl Group {
    /// A heading of commands.
    #[must_use]
    pub const fn new(name: &'static str) -> Self {
        Self { name }
    }
}

impl Flag {
    /// A switch by its long name alone: the start of a declaration.
    #[must_use]
    pub const fn long(name: &'static str, help: &'static str) -> Self {
        Self {
            short: None,
            long: Some(name),
            value: Value::Absent,
            help,
            scope: Scope::Local,
            abbreviation: Abbreviation::Prefix,
            repeat: Repeat::Last,
            heading: Heading::Options,
            variable: None,
            default: None,
            description: "",
            source: &[],
        }
    }

    /// A switch by its letter alone (GNU `cp`'s `-H`).
    #[must_use]
    pub const fn letter(letter: u8, help: &'static str) -> Self {
        Self {
            short: Some(Letter::new(letter)),
            long: None,
            ..Self::long("", help)
        }
    }

    /// The same flag with a letter too.
    #[must_use]
    pub const fn short(self, letter: u8) -> Self {
        Self {
            short: Some(Letter::new(letter)),
            ..self
        }
    }

    /// The same flag taking an argument always.
    #[must_use]
    pub const fn takes(self, argument: Argument) -> Self {
        Self {
            value: Value::Required(argument),
            ..self
        }
    }

    /// The same flag taking an argument in its word only.
    #[must_use]
    pub const fn may_take(self, argument: Argument) -> Self {
        Self {
            value: Value::Optional(argument),
            ..self
        }
    }

    /// The same flag reaching every command beneath.
    #[must_use]
    pub const fn global(self) -> Self {
        Self {
            scope: Scope::Global,
            ..self
        }
    }

    /// The same flag taken only by its whole name.
    #[must_use]
    pub const fn whole(self) -> Self {
        Self {
            abbreviation: Abbreviation::Whole,
            ..self
        }
    }

    /// The same flag collecting each argument given.
    #[must_use]
    pub const fn repeated(self) -> Self {
        Self {
            repeat: Repeat::Append,
            ..self
        }
    }

    /// The same flag under "Development options".
    #[must_use]
    pub const fn development(self) -> Self {
        Self {
            heading: Heading::Development,
            ..self
        }
    }

    /// The same flag with a variable of the environment standing for it.
    #[must_use]
    pub const fn variable(self, name: &'static str) -> Self {
        Self {
            variable: Some(name),
            ..self
        }
    }

    /// The same flag with an argument where nothing gives one.
    #[must_use]
    pub const fn default(self, argument: &'static str) -> Self {
        Self {
            default: Some(argument),
            ..self
        }
    }

    /// The same flag with what it does in full beneath its one line.
    #[must_use]
    pub const fn described(self, description: &'static str) -> Self {
        Self {
            description,
            ..self
        }
    }

    /// The same flag with what its help rests on.
    #[must_use]
    pub const fn sourced(self, source: &'static [Reference]) -> Self {
        Self { source, ..self }
    }

    /// Its name as a message writes it: `--name`, or `-x` where it has no
    /// long name.
    #[must_use]
    pub fn spelled(&self) -> String {
        match (self.long, self.short) {
            (Some(long), _) => format!("--{long}"),
            (None, Some(letter)) => format!("-{}", char::from(letter)),
            (None, None) => String::new(),
        }
    }

    /// Its argument, where it takes one.
    #[must_use]
    pub const fn argument(&self) -> Option<&Argument> {
        match &self.value {
            Value::Absent => None,
            Value::Required(argument) | Value::Optional(argument) => Some(argument),
        }
    }
}

impl Argument {
    /// An operand of `kind` named `name`, the object it is (CLI-020),
    /// checked as the kind says: a count or a number as a decimal `u64`, a
    /// duration as [`std::time::Duration`] reads it, a path not empty, a
    /// choice by its words, any other word taken.
    #[must_use]
    pub const fn new(name: &'static str, kind: Kind) -> Self {
        Self {
            name,
            kind,
            check: match kind {
                Kind::Count | Kind::Number => checked::<u64>,
                Kind::Duration => checked::<std::time::Duration>,
                Kind::File | Kind::Directory | Kind::Path => checked::<std::path::PathBuf>,
                Kind::Name(_)
                | Kind::Size
                | Kind::Moment
                | Kind::Text
                | Kind::Host
                | Kind::Sha256
                | Kind::Choice(_)
                | Kind::Pair(_) => checked::<std::ffi::OsString>,
            },
        }
    }

    /// A flag's value of `kind`, shown by the kind's name
    /// ([`Kind::placeholder`]) and checked as [`Argument::new`] checks it.
    #[must_use]
    pub const fn of(kind: Kind) -> Self {
        Self::new(kind.placeholder(), kind)
    }

    /// A value of `T`: its kind the type's own ([`FromArgument::KIND`]),
    /// shown by the kind's name, checked as `T` reads it.
    #[must_use]
    pub const fn read<T: FromArgument>() -> Self {
        Self {
            name: T::KIND.placeholder(),
            kind: T::KIND,
            check: checked::<T>,
        }
    }

    /// An argument that names one value of `T`, by its words.
    #[must_use]
    pub const fn choice<T: Choice>(name: &'static str) -> Self {
        Self {
            name,
            kind: Kind::Choice(T::NAMES),
            check: checked::<std::ffi::OsString>,
        }
    }

    /// The same argument, checked as the program reads it: as `T`.
    #[must_use]
    pub const fn read_as<T: FromArgument>(self) -> Self {
        Self {
            check: checked::<T>,
            ..self
        }
    }
}

impl Operand {
    /// An operand.
    #[must_use]
    pub const fn new(argument: Argument, arity: Arity, help: &'static str) -> Self {
        Self {
            argument,
            arity,
            help,
        }
    }
}

/// Whether `word` reads as `T`.
fn checked<T: FromArgument>(word: &OsStr) -> Result<(), Unreadable> {
    T::from_argument(word).map(|_| ())
}

/// What is wrong with a program's tree, each fault once, in the order of
/// the tree: a letter getopt cannot take (`?`, `:`, `;`, `-`, or no
/// visible ASCII); a name or letter twice in one command's table (its own
/// flags, the global ones above, `--help`, `--version`); a flag with no
/// name; a `whole` flag without a long name; a long name or command word
/// that is empty, begins with `-` or holds `=`; a variable or default where
/// the flag takes nothing, a variable twice, a default its check refuses;
/// a choice with a value of no word or an empty word; two repeated
/// operands; operands beside commands; a command that permutes always
/// whatever `POSIXLY_CORRECT` says and takes no operand; a command that
/// runs alone with no command beneath it; two commands of one name; a
/// relation naming a flag its command does not take; an exit status a
/// command gives that its program's table lacks, a status twice in the
/// table, and a usage status not in it; a command beside grouped ones with
/// no group, a group split or no heading; a tier whose name is given to a
/// flag the command does not take or that takes none in its word; a global
/// flag whose help is more than a short line; a flag's value shown by
/// another name than its kind's, a choice without a name; a line of a
/// command's help past eighty columns, and a text of its help the manual's
/// rendering does not carry in its order. Every program holds its tree to
/// this in a test, so that no tree the reader reads has one.
#[must_use]
pub fn faults(program: &Program) -> Vec<String> {
    let mut found = Vec::new();
    let mut variables: Vec<(&str, &Flag)> = Vec::new();
    level(
        program,
        program.root,
        &[],
        &mut vec![program.root.name],
        &mut variables,
        &mut found,
    );
    pages(program, &mut vec![program.root], &mut found);
    for (index, exit) in program.exits.iter().enumerate() {
        if program.exits[index + 1..]
            .iter()
            .any(|other| other.status == exit.status)
        {
            found.push(format!("exit status {} twice", exit.status));
        }
    }
    if !program
        .exits
        .iter()
        .any(|exit| exit.status == program.usage)
    {
        found.push(format!(
            "the usage status {} is not in the table",
            program.usage
        ));
    }
    found
}

/// The faults of the help of `path` and of every command beneath: a line
/// wider than a terminal of eighty columns (clarity-r83) -- a word the one
/// wrap cannot break, a term too long for its column -- and a text of the
/// command's one document that the terminal's rendering or the manual's
/// does not carry in its order (A17-7).
fn pages(program: &Program, path: &mut Vec<&'static Command>, found: &mut Vec<String>) {
    let at = path
        .iter()
        .map(|command| command.name)
        .collect::<Vec<_>>()
        .join(" ");
    let document = crate::help::document(program, path);
    for line in crate::help::terminal(&document).lines() {
        if atomos_terminal_text::width(line) > 80 {
            found.push(format!("{at}: a help line past eighty columns: {line:?}"));
        }
    }
    if let Some(why) = crate::help::disagreement(&document) {
        found.push(format!("{at}: {why}"));
    }
    let beneath = path.last().map_or(&[][..], |command| command.commands);
    for command in beneath {
        path.push(command);
        pages(program, path, found);
        path.pop();
    }
}

/// The faults of the flags `command` reads -- each of its own, a global
/// flag of a command above named again, a variable two flags name, and a
/// name or a letter twice in the table -- and the table.
fn table_faults(
    at: &str,
    command: &'static Command,
    inherited: &[&'static Flag],
    root: bool,
    variables: &mut Vec<(&'static str, &'static Flag)>,
    found: &mut Vec<String>,
) -> Vec<&'static Flag> {
    for flag in command.flags {
        if inherited.iter().any(|above| std::ptr::eq(*above, *flag)) {
            found.push(format!(
                "{at}: {} is a global flag of a command above",
                flag.spelled()
            ));
        }
    }
    // The flags the level reads, a restated global flag once: said above.
    let table: Vec<&'static Flag> = crate::reader::table_of(command, inherited, root)
        .into_iter()
        .enumerate()
        .filter(|(at, flag)| {
            *at < command.flags.len() || !command.flags.iter().any(|own| std::ptr::eq(*own, *flag))
        })
        .map(|(_, flag)| flag)
        .collect();
    for (index, flag) in table.iter().enumerate() {
        if command.flags.iter().any(|own| std::ptr::eq(*own, *flag)) {
            flag_faults(at, flag, found);
            if let Some(variable) = flag.variable {
                // One flag shared by several commands is one definition
                // (CLI-035), its variable said once.
                if variables
                    .iter()
                    .any(|(named, by)| *named == variable && !std::ptr::eq(*by, *flag))
                {
                    found.push(format!("{at}: the variable {variable} twice"));
                }
                variables.push((variable, flag));
            }
        }
        for other in &table[index + 1..] {
            if flag.long.is_some() && flag.long == other.long {
                found.push(format!("{at}: {} twice", flag.spelled()));
            }
            if let Some(letter) = flag.short.filter(|letter| other.short == Some(*letter)) {
                found.push(format!("{at}: -{} twice", char::from(letter)));
            }
        }
    }
    table
}

/// The faults of `command` and every command beneath it.
fn level(
    program: &Program,
    command: &'static Command,
    inherited: &[&'static Flag],
    path: &mut Vec<&'static str>,
    variables: &mut Vec<(&'static str, &'static Flag)>,
    found: &mut Vec<String>,
) {
    let at = path.join(" ");
    let table = table_faults(&at, command, inherited, path.len() == 1, variables, found);
    for operand in command.operands {
        argument_faults(&at, operand.argument.name, &operand.argument, found);
    }
    let repeated = command
        .operands
        .iter()
        .filter(|operand| matches!(operand.arity, Arity::Any | Arity::Some))
        .count();
    if repeated > 1 {
        found.push(format!("{at}: {repeated} repeated operands"));
    }
    if !command.commands.is_empty() && !command.operands.is_empty() {
        found.push(format!("{at}: operands beside commands"));
    }
    // The one exception to `POSIXLY_CORRECT` says something only where
    // options and operands can mix.
    if command.order == Order::PermuteAlways && command.operands.is_empty() {
        found.push(format!("{at}: permutes always, and takes no operand"));
    }
    // Running alone says something only where a command could be named.
    if command.alone && command.commands.is_empty() {
        found.push(format!("{at}: runs alone, and has no command beneath"));
    }
    group_faults(&at, command, found);
    if let Some(Tier::Named { by, .. }) = command.tier {
        if !table.iter().any(|taken| std::ptr::eq(*taken, by)) {
            found.push(format!(
                "{at}: its tier's name is given to {}, which it does not take",
                by.spelled()
            ));
        } else if !matches!(by.value, Value::Optional(_)) || by.long.is_none() {
            found.push(format!(
                "{at}: its tier's name is given to {}, which takes none in its word",
                by.spelled()
            ));
        }
    }
    for (index, beneath) in command.commands.iter().enumerate() {
        if !is_word(beneath.name) {
            found.push(format!("{at}: a command named {:?}", beneath.name));
        }
        if command.commands[index + 1..]
            .iter()
            .any(|other| other.name == beneath.name)
        {
            found.push(format!("{at}: two commands named {}", beneath.name));
        }
    }
    for relation in command.relations {
        let named: Vec<&'static Flag> = match relation {
            Relation::Conflicts(left, right) | Relation::Requires(left, right) => {
                vec![*left, *right]
            }
            Relation::AtLeastOne(flags) => flags.to_vec(),
        };
        for flag in named {
            if !table.iter().any(|taken| std::ptr::eq(*taken, flag)) {
                found.push(format!(
                    "{at}: a relation names {}, which it does not take",
                    flag.spelled()
                ));
            }
        }
    }
    for exit in command.exits {
        if !program
            .exits
            .iter()
            .any(|listed| std::ptr::eq(*listed, *exit))
        {
            found.push(format!(
                "{at}: exit status {} is not in the program's table",
                exit.status
            ));
        }
    }
    let mut passed: Vec<&'static Flag> = inherited.to_vec();
    passed.extend(
        command
            .flags
            .iter()
            .filter(|flag| flag.scope == Scope::Global),
    );
    for beneath in command.commands {
        path.push(beneath.name);
        level(program, beneath, &passed, path, variables, found);
        path.pop();
    }
}

/// The faults of the groups of the commands beneath `command`: a command
/// people see without a group beside one with a group, a group whose
/// commands do not stand together, a group named otherwise than a heading.
fn group_faults(at: &str, command: &Command, found: &mut Vec<String>) {
    let shown: Vec<&&Command> = command
        .commands
        .iter()
        .filter(|beneath| beneath.shown)
        .collect();
    if !shown.iter().any(|beneath| beneath.group.is_some()) {
        return;
    }
    let mut ended: Vec<&Group> = Vec::new();
    let mut current: Option<&Group> = None;
    for beneath in shown {
        let Some(group) = beneath.group else {
            found.push(format!(
                "{at}: {} has no group beside grouped commands",
                beneath.name
            ));
            continue;
        };
        if current.is_some_and(|open| std::ptr::eq(open, group)) {
            continue;
        }
        if ended.iter().any(|done| std::ptr::eq(*done, group)) {
            found.push(format!("{at}: the group {:?} is split", group.name));
        } else if !says_a_heading(group.name) {
            found.push(format!(
                "{at}: the group {:?} is no heading: a capital first, no full stop",
                group.name
            ));
        }
        ended.extend(current.replace(group));
    }
}

/// Whether `name` reads as a heading: not empty, a capital first, no full
/// stop last, one line.
fn says_a_heading(name: &str) -> bool {
    name.starts_with(|letter: char| letter.is_ascii_uppercase())
        && !name.ends_with('.')
        && !name.contains('\n')
}

/// The faults of one flag, alone.
fn flag_faults(at: &str, flag: &Flag, found: &mut Vec<String>) {
    let spelled = flag.spelled();
    if flag.scope == Scope::Global && !crate::help::one_line(flag) {
        found.push(format!(
            "{at}: {spelled} is global, and its help is more than one line"
        ));
    }
    if flag.long.is_none() && flag.short.is_none() {
        found.push(format!("{at}: a flag with no name"));
    }
    if let Some(long) = flag.long
        && !is_word(long)
    {
        found.push(format!("{at}: a flag named {long:?}"));
    }
    if flag.abbreviation == Abbreviation::Whole && flag.long.is_none() {
        found.push(format!("{at}: {spelled} is whole without a long name"));
    }
    match flag.argument() {
        None => {
            if flag.variable.is_some() || flag.default.is_some() {
                found.push(format!(
                    "{at}: {spelled} takes nothing, and has a variable or a default"
                ));
            }
        }
        Some(argument) => {
            argument_faults(at, &spelled, argument, found);
            match argument.kind {
                Kind::Choice(_) if argument.name.is_empty() => {
                    found.push(format!("{at}: {spelled}'s choice has no name"));
                }
                Kind::Choice(_) => {}
                kind if argument.name != kind.placeholder() => found.push(format!(
                    "{at}: {spelled}'s value is shown as {}, where its kind's name is {}",
                    argument.name,
                    kind.placeholder()
                )),
                _ => {}
            }
            if let Some(default) = flag.default
                && (argument.check)(OsStr::new(default)).is_err()
            {
                found.push(format!("{at}: {spelled}'s default {default:?} is none"));
            }
            if let (Some(default), Kind::Choice(words)) = (flag.default, argument.kind)
                && !words.iter().any(|group| group.first() == Some(&default))
            {
                found.push(format!(
                    "{at}: {spelled}'s default {default:?} is no value's whole word"
                ));
            }
        }
    }
}

/// The faults of an argument's choice.
fn argument_faults(at: &str, of: &str, argument: &Argument, found: &mut Vec<String>) {
    if let Kind::Choice(groups) = argument.kind
        && groups
            .iter()
            .any(|group| group.is_empty() || group.iter().any(|word| word.is_empty()))
    {
        found.push(format!("{at}: {of} has a value with no word"));
    }
}

/// Whether a name can stand as a command's word or after `--`: not empty,
/// no `-` first, no `=`, no white space.
fn is_word(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes[0] != b'-'
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_graphic() && *byte != b'=')
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use crate::grammar::{
        Abbreviation, Argument, Arity, Command, Exit, Flag, Group, Heading, Kind, Operand, Pair,
        Program, Relation, Repeat, Scope, Tier, Value, faults,
    };
    use crate::scan::{Letter, Order};
    use crate::value::Choice;

    /// A choice of two values, the second by two words.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Spoken {
        Always,
        Never,
    }

    impl Choice for Spoken {
        const NAMES: &'static [&'static [&'static str]] = &[&["always"], &["never", "no"]];
        const VALUES: &'static [Self] = &[Self::Always, Self::Never];
    }

    static OK: Exit = Exit {
        status: 0,
        meaning: "if OK",
    };
    static USAGE: Exit = Exit {
        status: 2,
        meaning: "if the command line is wrong",
    };
    static USAGE_AGAIN: Exit = Exit {
        status: 2,
        meaning: "again",
    };
    static STRAY: Exit = Exit {
        status: 9,
        meaning: "not in the table",
    };

    static NAMELESS: Flag = Flag {
        long: None,
        ..Flag::long("", "no name at all")
    };
    static WHOLE_LETTER: Flag = Flag::letter(b'w', "whole without a name").whole();
    static DASHED: Flag = Flag::long("-x", "a name after three dashes");
    static EQUALS: Flag = Flag::long("a=b", "a name `=` would cut");
    static SWITCH_WITH_VARIABLE: Flag = Flag::long("quiet", "a switch").variable("QUIET");
    static SIZE: Flag = Flag::long("size", "a number")
        .takes(Argument::new("SIZE", Kind::Number))
        .default("many")
        .variable("SIZE");
    static SIZE_AGAIN: Flag = Flag::long("count", "the same variable")
        .takes(Argument::of(Kind::Count))
        .variable("SIZE");
    static LOUD: Flag = Flag::long(
        "loud",
        "a global flag whose help runs past the one line every command beneath shows",
    )
    .global();
    static NAMELESS_CHOICE: Flag =
        Flag::long("pick", "a choice of no name").takes(Argument::new("", Kind::Choice(&[&["a"]])));
    static COLOUR: Flag = Flag::long("colour", "a choice")
        .takes(Argument::new(
            "WHEN",
            Kind::Choice(&[&["always"], &[], &[""]]),
        ))
        .default("yes");
    static VERBOSE: Flag = Flag::long("verbose", "global").short(b'v').global();
    static VERBATIM: Flag = Flag::long("verbatim", "the same letter").short(b'v');
    static HELP_AGAIN: Flag = Flag::long("help", "a second --help");
    static ELSEWHERE: Flag = Flag::long("elsewhere", "taken by no command");

    static BENEATH: Command = Command {
        flags: &[&VERBATIM, &HELP_AGAIN, &SIZE_AGAIN, &VERBOSE],
        operands: &[
            Operand::new(Argument::new("A", Kind::Text), Arity::Any, "first"),
            Operand::new(Argument::new("B", Kind::Text), Arity::Some, "second"),
        ],
        relations: &[Relation::Requires(&VERBATIM, &ELSEWHERE)],
        exits: &[&OK, &STRAY],
        ..Command::named("run", "Run it")
    };
    static TWIN: Command = Command {
        order: Order::PermuteAlways,
        alone: true,
        ..Command::named("run", "Run it again")
    };
    static DASH_COMMAND: Command = Command::named("-run", "A command named as an option");
    static ROOT: Command = Command {
        flags: &[
            &NAMELESS,
            &WHOLE_LETTER,
            &DASHED,
            &EQUALS,
            &SWITCH_WITH_VARIABLE,
            &SIZE,
            &COLOUR,
            &VERBOSE,
            &LOUD,
            &NAMELESS_CHOICE,
        ],
        operands: &[Operand::new(
            Argument::new("WHEN", Kind::Choice(&[&[]])),
            Arity::One,
            "a stray operand",
        )],
        commands: &[&BENEATH, &TWIN, &DASH_COMMAND],
        relations: &[
            Relation::Conflicts(&VERBOSE, &SIZE),
            Relation::AtLeastOne(&[&ELSEWHERE]),
        ],
        ..Command::named("faulty", "Every fault at once")
    };
    static FAULTY: Program = Program {
        root: &ROOT,
        usage: 1,
        exits: &[&OK, &USAGE, &USAGE_AGAIN],
    };

    static SHARED: Flag = Flag::long("cache-size", "one flag of two commands")
        .takes(Argument::of(Kind::Count))
        .variable("ATOMOS_CACHE_SIZE");
    static FIRST: Command = Command {
        flags: &[&SHARED],
        ..Command::named("first", "The first to take the shared flag")
    };
    static SECOND: Command = Command {
        flags: &[&SHARED],
        ..Command::named("second", "The second to take it")
    };
    static SOUND: Command = Command {
        flags: &[&VERBOSE],
        commands: &[&FIRST, &SECOND],
        alone: true,
        exits: &[&OK, &USAGE],
        ..Command::named(
            "sound",
            "A tree without a fault, one flag shared by two commands",
        )
    };
    static SOUND_PROGRAM: Program = Program {
        root: &SOUND,
        usage: 2,
        exits: &[&OK, &USAGE],
    };

    /// Verifies: REQ-ARG-8. Technique: partition (one breaker per fault).
    /// Oracle: specification (the faults `faults` names; a letter getopt
    /// cannot take is refused when the tree is built, by [`Letter::new`]).
    #[test]
    fn every_fault_of_a_tree_is_named_once_and_a_sound_tree_has_none() {
        assert_eq!(
            faults(&FAULTY),
            vec![
                "faulty: a flag with no name",
                "faulty: -w is whole without a long name",
                "faulty: a flag named \"-x\"",
                "faulty: a flag named \"a=b\"",
                "faulty: --quiet takes nothing, and has a variable or a default",
                "faulty: --size's value is shown as SIZE, where its kind's name is NUMBER",
                "faulty: --size's default \"many\" is none",
                "faulty: --colour has a value with no word",
                "faulty: --colour's default \"yes\" is no value's whole word",
                "faulty: --loud is global, and its help is more than one line",
                "faulty: --pick's choice has no name",
                "faulty: WHEN has a value with no word",
                "faulty: operands beside commands",
                "faulty: two commands named run",
                "faulty: a command named \"-run\"",
                "faulty: a relation names --elsewhere, which it does not take",
                "faulty run: --verbose is a global flag of a command above",
                "faulty run: -v twice",
                "faulty run: --help twice",
                "faulty run: the variable SIZE twice",
                "faulty run: 2 repeated operands",
                "faulty run: a relation names --elsewhere, which it does not take",
                "faulty run: exit status 9 is not in the program's table",
                "faulty run: permutes always, and takes no operand",
                "faulty run: runs alone, and has no command beneath",
                "exit status 2 twice",
                "the usage status 1 is not in the table",
            ]
        );
        assert_eq!(faults(&SOUND_PROGRAM), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-8 (clarity-r83: no help line past eighty
    /// columns), REQ-ARG-9 (A17-7: both renderings carry the document).
    /// Technique: boundary (a word of 51 columns after the help's column
    /// ends a line at 81; one of 50 at 80) and error guessing (a summary
    /// ending as a continued example does). Oracle: specification (a
    /// terminal of eighty columns; the wrap breaks between words alone; a
    /// text a rendering does not carry is named with its command).
    #[test]
    fn a_help_line_past_eighty_columns_is_a_fault_and_one_of_eighty_none() {
        static WIDE: Flag = Flag::long(
            "wide",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        );
        static EIGHTY: Flag = Flag::long(
            "eighty",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        );
        static NARROW: Command = Command {
            flags: &[&EIGHTY],
            exits: &[&OK],
            ..Command::named("narrow", "A help of eighty columns at the most")
        };
        static CONTINUED: Command = Command {
            exits: &[&OK],
            ..Command::named("continued", r"Ends as a shell's line goes on \")
        };
        static BROAD: Command = Command {
            flags: &[&WIDE],
            commands: &[&NARROW, &CONTINUED],
            exits: &[&OK, &USAGE],
            ..Command::named("broad", "A help a line of which is wider")
        };
        static BROAD_PROGRAM: Program = Program {
            root: &BROAD,
            usage: 2,
            exits: &[&OK, &USAGE],
        };
        let found = faults(&BROAD_PROGRAM);
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(
            found[0].starts_with("broad: a help line past eighty columns: \"      --wide"),
            "{found:?}"
        );
        // On the page that lists the command and on its own.
        assert_eq!(
            found[1..],
            [
                r#"broad: the terminal's rendering lacks "Ends as a shell's line goes on \\""#,
                r#"broad continued: the terminal's rendering lacks "Ends as a shell's line goes on \\""#,
            ],
            "a summary the terminal's reading takes for a continued example is no text it carries"
        );
    }

    /// Verifies: REQ-ARG-8, REQ-ARG-9. Technique: partition (one breaker
    /// per fault of the groups and the tiers, a hidden command among
    /// grouped ones). Oracle: specification (every command people see at a
    /// grouped level has a group, each group's commands stand together,
    /// a group is named as a heading; a T2 tier's name is given to a flag
    /// the command takes, in its word).
    #[test]
    fn a_group_and_a_tier_are_held_to_their_form() {
        static ONE: Group = Group::new("One");
        static TWO: Group = Group::new("Two");
        static LOWER: Group = Group::new("lower.");
        static NAMED: Flag = Flag::long("yes", "nobody is there")
            .may_take(Argument::of(Kind::Name("device")))
            .global();
        static SWITCH: Flag = Flag::long("sure", "nobody is there");
        static ELSEWHERE_NAMED: Flag =
            Flag::long("name", "a name").may_take(Argument::of(Kind::Name("disk")));
        static FIRST: Command = Command {
            group: Some(&ONE),
            ..Command::named("a", "The first")
        };
        static SECOND: Command = Command {
            group: Some(&TWO),
            ..Command::named("b", "The second")
        };
        static THIRD: Command = Command {
            group: Some(&ONE),
            ..Command::named("c", "The third, of the first's group")
        };
        static HIDDEN: Command = Command {
            shown: false,
            ..Command::named("__d", "Not for people, and in no group")
        };
        static UNGROUPED: Command = Command::named("e", "In no group");
        static LOWERED: Command = Command {
            group: Some(&LOWER),
            tier: Some(Tier::Named {
                by: &ELSEWHERE_NAMED,
                kind: Kind::Name("disk"),
            }),
            ..Command::named("f", "Confirmed by a flag it does not take")
        };
        static SWITCHED: Command = Command {
            group: Some(&LOWER),
            flags: &[&SWITCH],
            tier: Some(Tier::Named {
                by: &SWITCH,
                kind: Kind::Name("disk"),
            }),
            ..Command::named("g", "Confirmed by a switch")
        };
        static CONFIRMED: Command = Command {
            group: Some(&LOWER),
            tier: Some(Tier::Named {
                by: &NAMED,
                kind: Kind::Name("device"),
            }),
            ..Command::named("h", "Confirmed by the global flag's name")
        };
        static TOP: Command = Command {
            flags: &[&NAMED],
            commands: &[
                &FIRST, &SECOND, &THIRD, &HIDDEN, &UNGROUPED, &LOWERED, &SWITCHED, &CONFIRMED,
            ],
            ..Command::named("grouping", "Groups and tiers")
        };
        static GROUPING: Program = Program {
            root: &TOP,
            usage: 2,
            exits: &[&USAGE],
        };
        assert_eq!(
            faults(&GROUPING),
            vec![
                "grouping: the group \"One\" is split",
                "grouping: e has no group beside grouped commands",
                "grouping: the group \"lower.\" is no heading: a capital first, no full stop",
                "grouping f: its tier's name is given to --name, which it does not take",
                "grouping g: its tier's name is given to --sure, which takes none in its word",
            ]
        );
        assert_eq!(Group::new("Start"), Group { name: "Start" });
    }

    /// Verifies: REQ-ARG-8. Technique: boundary (each kind, a pair shown
    /// by its kinds' names, and a pair shown otherwise, of a choice or with
    /// a separator no one can see). Oracle: specification (the closed list
    /// of value kinds and the name each is shown by, clarity round 6, H6).
    #[test]
    fn every_kind_is_shown_by_its_one_name() {
        static DAYS: Pair = Pair::new(Kind::Name("key"), b'=', Kind::Duration, "NAME=DURATION");
        assert_eq!(
            [
                Kind::File,
                Kind::Directory,
                Kind::Path,
                Kind::Name("machine"),
                Kind::Size,
                Kind::Duration,
                Kind::Moment,
                Kind::Text,
                Kind::Host,
                Kind::Count,
                Kind::Number,
                Kind::Sha256,
                Kind::Choice(&[&["a"]]),
                Kind::Pair(&DAYS),
            ]
            .map(|kind| kind.placeholder()),
            [
                "FILE",
                "DIRECTORY",
                "PATH",
                "NAME",
                "SIZE",
                "DURATION",
                "MOMENT",
                "TEXT",
                "HOST",
                "COUNT",
                "NUMBER",
                "SHA256",
                "",
                "NAME=DURATION"
            ]
        );
        assert_eq!(
            (DAYS.first, DAYS.separator, DAYS.second),
            (Kind::Name("key"), b'=', Kind::Duration)
        );
        let refused = |build: fn()| std::panic::catch_unwind(build).is_err();
        assert!(refused(|| {
            let _built = Pair::new(Kind::Text, b'=', Kind::Count, "TEXT=NUMBER");
        }));
        assert!(refused(|| {
            let _built = Pair::new(Kind::Text, b'=', Kind::Count, "TEXT=COUNTS");
        }));
        assert!(refused(|| {
            let _built = Pair::new(Kind::Text, b' ', Kind::Count, "TEXT COUNT");
        }));
        assert!(refused(|| {
            let _built = Pair::new(Kind::Choice(&[&["a"]]), b'=', Kind::Count, "=COUNT");
        }));
        assert!(refused(|| {
            let _built = Pair::new(Kind::Text, b'=', Kind::Count, "TEXT:COUNT");
        }));
        let built = Pair::new(Kind::Host, b':', Kind::Count, "HOST:COUNT");
        assert_eq!(
            (built.first, built.separator, built.second, built.name),
            (Kind::Host, b':', Kind::Count, "HOST:COUNT")
        );
        assert_eq!(Argument::of(Kind::File).name, "FILE");
        assert_eq!(
            (
                Argument::read::<std::time::Duration>().name,
                Argument::read::<u8>().kind
            ),
            ("DURATION", Kind::Count)
        );
    }

    /// Verifies: REQ-ARG-8. Technique: partition (each builder of a flag,
    /// an argument of each kind, an operand and a command). Oracle:
    /// specification (a builder sets the field it names, and only it).
    #[test]
    fn every_builder_sets_the_field_it_names() {
        static SOURCE: [atomos_error::Reference; 1] = [atomos_error::Reference::decision(57)];
        let flag = Flag::long("log", "where the log goes")
            .short(b'l')
            .takes(Argument::new("FILE", Kind::Path))
            .global()
            .whole()
            .repeated()
            .development()
            .variable("ATOMOS_LOG")
            .default("-")
            .described("Where the log goes, or - for the standard error.")
            .sourced(&SOURCE);
        assert_eq!(
            (flag.long, flag.short, flag.help),
            (Some("log"), Some(Letter::new(b'l')), "where the log goes")
        );
        assert_eq!(
            (flag.description, flag.source),
            (
                "Where the log goes, or - for the standard error.",
                &SOURCE[..]
            )
        );
        assert!(matches!(
            flag.value,
            Value::Required(Argument { name: "FILE", .. })
        ));
        assert_eq!(
            (flag.scope, flag.abbreviation, flag.repeat, flag.heading),
            (
                Scope::Global,
                Abbreviation::Whole,
                Repeat::Append,
                Heading::Development
            )
        );
        assert_eq!(
            (flag.variable, flag.default),
            (Some("ATOMOS_LOG"), Some("-"))
        );
        let letter = Flag::letter(b'c', "compress").may_take(Argument::new("LEVEL", Kind::Number));
        assert_eq!((letter.long, letter.short), (None, Some(Letter::new(b'c'))));
        assert!(matches!(
            letter.value,
            Value::Optional(Argument { name: "LEVEL", .. })
        ));
        assert_eq!(
            (
                letter.scope,
                letter.abbreviation,
                letter.repeat,
                letter.heading
            ),
            (
                Scope::Local,
                Abbreviation::Prefix,
                Repeat::Last,
                Heading::Options
            )
        );
        let checks = |argument: &Argument| {
            [OsStr::new("12"), OsStr::new(""), OsStr::new("x")]
                .map(|word| (argument.check)(word).is_ok())
        };
        assert_eq!(
            checks(&Argument::new("N", Kind::Number)),
            [true, false, false]
        );
        assert_eq!(checks(&Argument::new("P", Kind::Path)), [true, false, true]);
        assert_eq!(
            checks(&Argument::new("D", Kind::Duration)),
            [true, false, false]
        );
        assert_eq!(checks(&Argument::new("T", Kind::Text)), [true, true, true]);
        assert_eq!(
            checks(&Argument::new("M", Kind::Name("machine"))),
            [true, true, true]
        );
        assert_eq!(
            checks(&Argument::new("N", Kind::Number).read_as::<u8>()),
            [true, false, false]
        );
        let chosen = Argument::choice::<Spoken>("WHEN");
        assert_eq!((chosen.name, checks(&chosen)), ("WHEN", [true, true, true]));
        assert!(matches!(chosen.kind, Kind::Choice(names) if names == Spoken::NAMES));
        let operand = Operand::new(Argument::new("FILE", Kind::Path), Arity::Some, "the files");
        assert_eq!(
            (operand.argument.name, operand.arity, operand.help),
            ("FILE", Arity::Some, "the files")
        );
        let command = Command::named("show", "Show it");
        assert_eq!(
            (command.name, command.summary, command.shown, command.alone),
            ("show", "Show it", true, false)
        );
        assert!(
            command.flags.is_empty() && command.commands.is_empty() && command.exits.is_empty()
        );
    }

    /// Verifies: REQ-ARG-8. Technique: partition. Oracle: specification
    /// (a message names a flag by its long name, else its letter).
    #[test]
    fn a_flag_is_spelled_by_its_long_name_else_its_letter() {
        assert_eq!(VERBOSE.spelled(), "--verbose");
        assert_eq!(WHOLE_LETTER.spelled(), "-w");
        assert_eq!(NAMELESS.spelled(), "");
        assert!(VERBOSE.argument().is_none());
        assert_eq!(SIZE.argument().map(|argument| argument.name), Some("SIZE"));
    }
}
