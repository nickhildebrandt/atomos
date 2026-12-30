// SPDX-License-Identifier: MIT OR Apache-2.0

//! The grammar as data: every command, flag and operand a program takes,
//! declared once as `static` items, which the reader, the help, the
//! completion and the surface all read. Nothing is built when the program
//! starts: the tree is in the program's read-only data, and a flag several
//! commands take is one item they all name, compared by identity.

use std::ffi::OsStr;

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
    /// The name the help and the usage line show, in capitals.
    pub name: &'static str,
    /// What it is, for the completion and the surface.
    pub kind: Kind,
    /// Whether a word is one: the reading of the type the program takes it
    /// as ([`FromArgument`]), its value left.
    pub check: fn(&OsStr) -> Result<(), Unreadable>,
}

/// What an argument is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Any text.
    Text,
    /// A path of the file system.
    Path,
    /// A whole number.
    Number,
    /// One of a closed list of values, each named by one word or by several
    /// that mean the same (`always`, `yes`, `force`), the first its whole
    /// form; a word is taken by any prefix that names one value alone
    /// (gnulib's `argmatch`).
    Choice(&'static [&'static [&'static str]]),
    /// A name of the program's own objects, which the program completes
    /// from its own state (a machine, an administrator).
    Name(&'static str),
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
        }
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
    /// An argument of `kind`, checked as the kind says: a number as a
    /// decimal `u64`, a choice by its words, a path not empty, any other
    /// word taken.
    #[must_use]
    pub const fn new(name: &'static str, kind: Kind) -> Self {
        Self {
            name,
            kind,
            check: match kind {
                Kind::Number => checked::<u64>,
                Kind::Path => checked::<std::path::PathBuf>,
                Kind::Text | Kind::Choice(_) | Kind::Name(_) => checked::<std::ffi::OsString>,
            },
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
/// table, and a usage status not in it. Every program holds its tree to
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

/// The faults of one flag, alone.
fn flag_faults(at: &str, flag: &Flag, found: &mut Vec<String>) {
    let spelled = flag.spelled();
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
        Abbreviation, Argument, Arity, Command, Exit, Flag, Heading, Kind, Operand, Program,
        Relation, Repeat, Scope, Value, faults,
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
        .takes(Argument::new("COUNT", Kind::Number))
        .variable("SIZE");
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
        .takes(Argument::new("SIZE", Kind::Number))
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
                "faulty: --size's default \"many\" is none",
                "faulty: --colour has a value with no word",
                "faulty: --colour's default \"yes\" is no value's whole word",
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

    /// Verifies: REQ-ARG-8. Technique: partition (each builder of a flag,
    /// an argument of each kind, an operand and a command). Oracle:
    /// specification (a builder sets the field it names, and only it).
    #[test]
    fn every_builder_sets_the_field_it_names() {
        let flag = Flag::long("log", "where the log goes")
            .short(b'l')
            .takes(Argument::new("FILE", Kind::Path))
            .global()
            .whole()
            .repeated()
            .development()
            .variable("ATOMOS_LOG")
            .default("-");
        assert_eq!(
            (flag.long, flag.short, flag.help),
            (Some("log"), Some(Letter::new(b'l')), "where the log goes")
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
