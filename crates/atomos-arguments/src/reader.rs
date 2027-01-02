// SPDX-License-Identifier: MIT OR Apache-2.0

//! The reader: an argument vector read by a program's tree, level by level,
//! each level by the scanner (`getopt_long`).
//!
//! A command with commands beneath it is read in POSIX's order: its
//! options, then the word naming a command beneath it, matched whole -- no
//! GNU program abbreviates a command, and getopt has none. The command at
//! the end is read in its own order: GNU's permutation, or POSIX's where it
//! asks for it or `POSIXLY_CORRECT` is set. A `--` before a command's word
//! makes every word after that command's word an operand. Every level's
//! table holds its own flags, the global flags of the levels above and
//! `--help`; the root's holds `--version` too. `--help` and `--version` act
//! where they stand, as GNU's programs do: a refusal before them wins, and
//! nothing after them is read. Each argument is checked where it stands,
//! a choice's word made whole; then the operands are given to the declared
//! ones by count, the variables of the environment stand for the flags not
//! given, and the relations of the flags are held.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;

use crate::grammar::{
    Abbreviation, Argument, Arity, Command, Flag, Kind, Operand, Program, Relation, Scope, Value,
};
use crate::scan::{Item, Named, Order, Refused, Scanner, Switch, Takes};
use crate::value::{FromArgument, Matched, Unreadable, argmatch};

/// `--help`, which every command takes.
pub static HELP: Flag = Flag::long("help", "display this help and exit");

/// `--version`, which the program takes at its root.
pub static VERSION: Flag = Flag::long("version", "output version information and exit");

/// The long name of [`APP_SERVICE`], the switch a desktop app's unit starts
/// it with (decision 0239 as amended 2026-12-25 and 2026-12-27): GLib's
/// own, `GApplication`'s, as long as GLib reads an app's command line. The
/// own application library names it anew when it takes the hand-over to
/// the app's one instance (uiapplication1), here and nowhere else.
pub const APP_SERVICE_NAME: &str = "gapplication-service";

/// The switch a desktop app's unit starts it with: the start by the
/// session bus as its service, with no window, for the call it was started
/// for. Declared once, beside the help and the version: every app's tree
/// takes it, and the unit's writer, the tests that start an app as its unit
/// does and the kit read its name here ([`APP_SERVICE_NAME`]).
pub static APP_SERVICE: Flag = Flag::long(
    APP_SERVICE_NAME,
    "start as the session bus's service, with no window, for the call it was started for",
);

/// What the environment says to the reader: `POSIXLY_CORRECT`, and the
/// variables that stand for flags.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Environment {
    /// `POSIXLY_CORRECT` is set: every command reads its operands in
    /// POSIX's order.
    pub posixly_correct: bool,
    /// The variables a tree's flags name, with their values, where set.
    pub variables: BTreeMap<String, OsString>,
}

impl Environment {
    /// The environment of this process as `program` reads it: whether
    /// `POSIXLY_CORRECT` is set, and each variable its tree names that is.
    #[must_use]
    pub fn of_process(program: &Program) -> Self {
        let mut variables = BTreeMap::new();
        let mut commands = vec![program.root];
        while let Some(command) = commands.pop() {
            for name in command.flags.iter().filter_map(|flag| flag.variable) {
                if let Some(value) = std::env::var_os(name) {
                    variables.insert(name.to_owned(), value);
                }
            }
            commands.extend(command.commands);
        }
        Self {
            posixly_correct: std::env::var_os("POSIXLY_CORRECT").is_some(),
            variables,
        }
    }
}

/// What an argument vector asks.
#[derive(Debug)]
pub enum Asked {
    /// A command to run.
    Run(Invocation),
    /// The help of the command at the end of this path.
    Help(Vec<&'static Command>),
    /// The program's version.
    Version,
}

/// A command and everything given to it.
#[derive(Debug)]
pub struct Invocation {
    /// The root, the commands named beneath it, the command to run last.
    pub path: Vec<&'static Command>,
    /// Every flag given at any level, in order, then those a variable
    /// stands for.
    pub given: Vec<Given>,
    /// The operands of the command to run, each a choice's whole word.
    pub operands: Vec<OsString>,
    /// For each operand, the place of the declared operand that took it.
    pub assigned: Vec<usize>,
}

/// A flag given.
#[derive(Debug, Clone)]
pub struct Given {
    /// Which.
    pub flag: &'static Flag,
    /// Its argument, a choice's whole word.
    pub argument: Option<OsString>,
    /// How it was given.
    pub source: Source,
}

/// How a flag was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// By its letter.
    Letter,
    /// By its whole long name.
    Name,
    /// By a prefix of its long name.
    Prefix,
    /// By its variable of the environment.
    Variable,
}

/// Why an argument vector asks nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}", String::from_utf8_lossy(&self.text()))]
pub enum Refusal {
    /// The scanner's refusal, as glibc words it; and where it refused a
    /// long option it has none of, or one a prefix of several begins, the
    /// long names of the level nearest it, by the one suggestion of atomos
    /// ([`atomos_text_location::near`]): data for a program to say as it
    /// says its refusals, which [`Error::report`] keeps in GNU's words,
    /// naming none (D-20261223-0818-4).
    Scan(Refused, Vec<&'static str>),
    /// A flag taken only whole, given by a prefix (GNU's `rm`: "you may not
    /// abbreviate the --no-preserve-root option").
    Abbreviated(&'static str),
    /// A word where a command is named that names none.
    UnknownCommand {
        /// The word.
        word: OsString,
        /// The shown commands whose names are nearest it, by the one
        /// suggestion of atomos ([`atomos_text_location::near`]); none where
        /// none is near.
        nearest: Vec<&'static str>,
    },
    /// No command named where one must be.
    MissingCommand,
    /// An operand missing.
    MissingOperand(&'static str),
    /// A word no operand takes.
    ExtraOperand(OsString),
    /// An argument its flag, variable or operand cannot read.
    InvalidArgument {
        /// The flag (`--sort`), variable or operand (`MACHINE`).
        of: String,
        /// Whether `of` is an operand, which the refusal names in a
        /// person's words (`invalid seconds '1.5'`), where a flag and a
        /// variable are named as they are written, in GNU's words.
        operand: bool,
        /// The word.
        word: OsString,
        /// Why.
        why: Why,
    },
    /// Two flags given together that never go together.
    Conflict(String, String),
    /// A flag given without one it needs.
    Requires(String, String),
    /// None of the flags of which one must be given.
    Missing(Vec<String>),
}

/// Why an argument was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    /// It names none of these words, or more than one value by a prefix.
    Choices {
        /// The words, by value.
        words: &'static [&'static [&'static str]],
        /// It began words of more than one value.
        ambiguous: bool,
    },
    /// What the reading of its type says.
    Unreadable(Unreadable),
}

/// A refused argument vector: what was refused, under which command, and
/// the status the program exits with.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{refusal}")]
pub struct Error {
    /// The root and the commands named before the refusal, whose help the
    /// report points to.
    pub path: Vec<&'static Command>,
    /// What was refused.
    pub refusal: Refusal,
    /// The program's usage status.
    pub status: u8,
}

impl Error {
    /// The names nearest the word refused, by the one suggestion of atomos
    /// ([`atomos_text_location::near`]): a long option's, the level's long
    /// names; an unknown command's, the commands shown; none for any other
    /// refusal. Data for a program to say as it says its refusals;
    /// [`Error::report`] keeps GNU's words and names none
    /// (D-20261223-0818-4).
    #[must_use]
    pub fn nearest(&self) -> &[&'static str] {
        match &self.refusal {
            Refusal::Scan(_, nearest) | Refusal::UnknownCommand { nearest, .. } => nearest,
            _ => &[],
        }
    }

    /// What the program writes to standard error: the refusal after
    /// `program: ` -- `program` as the program was called, `argv[0]`, as
    /// glibc and coreutils write it -- and GNU's pointer to the help of the
    /// command reached.
    #[must_use]
    pub fn report(&self, program: &OsStr) -> Vec<u8> {
        let mut text = program.as_bytes().to_vec();
        text.extend_from_slice(b": ");
        text.extend_from_slice(&self.refusal.text());
        text.extend_from_slice(b"\nTry '");
        text.extend_from_slice(program.as_bytes());
        for command in self.path.iter().skip(1) {
            text.push(b' ');
            text.extend_from_slice(command.name.as_bytes());
        }
        text.extend_from_slice(b" --help' for more information.\n");
        text
    }
}

/// Reads `words`, the program's name not among them, by `program`'s tree.
///
/// # Errors
///
/// The first thing wrong, in the order the words stand; then a missing
/// operand or command, then a variable that does not read, then the
/// relations of the flags.
pub fn read(
    program: &Program,
    words: &[OsString],
    environment: &Environment,
) -> Result<Asked, Error> {
    let mut path: Vec<&'static Command> = vec![program.root];
    walk(&mut path, words, environment).map_err(|refusal| Error {
        path,
        refusal,
        status: program.usage,
    })
}

/// The levels of the tree read one after the other, `path` growing by each
/// command named.
fn walk(
    path: &mut Vec<&'static Command>,
    words: &[OsString],
    environment: &Environment,
) -> Result<Asked, Refusal> {
    let mut inherited: Vec<&'static Flag> = Vec::new();
    let mut given: Vec<Given> = Vec::new();
    let mut rest: &[OsString] = words;
    let mut sealed = false;
    loop {
        let command = path[path.len() - 1];
        let table = table_of(command, &inherited, path.len() == 1);
        let switches = switches(&table);
        if command.commands.is_empty() {
            let mut operands = Vec::new();
            if sealed {
                operands = rest.to_vec();
            } else {
                let order = command.order.under(environment.posixly_correct);
                for item in Scanner::new(&switches, rest, order) {
                    match item.map_err(|refused| scanned(refused, &table))? {
                        Item::Operand(word) => operands.push(word),
                        Item::Option {
                            key,
                            argument,
                            named,
                        } => {
                            if let Some(asked) =
                                take(table[key], argument, named, path, &mut given)?
                            {
                                return Ok(asked);
                            }
                        }
                    }
                }
            }
            return ran(path, given, operands, environment);
        }
        // A command that runs alone reads its own flags only where it runs
        // so: where a command beneath it is named, its level reads what that
        // command takes from above, which refuses them as unrecognised.
        let (table, switches) = if command.alone && names_beneath(&switches, rest, sealed) {
            let table: Vec<&'static Flag> = table
                .into_iter()
                .filter(|flag| {
                    flag.scope == Scope::Global
                        || !command.flags.iter().any(|own| std::ptr::eq(*own, *flag))
                })
                .collect();
            let switches = self::switches(&table);
            (table, switches)
        } else {
            (table, switches)
        };
        let mut scanner = Scanner::new(&switches, rest, Order::RequireOrder);
        if !sealed {
            while let Some(item) = scanner.next_before_operand() {
                if let Item::Option {
                    key,
                    argument,
                    named,
                } = item.map_err(|refused| scanned(refused, &table))?
                    && let Some(asked) = take(table[key], argument, named, path, &mut given)?
                {
                    return Ok(asked);
                }
            }
            sealed = scanner.ended_options();
        }
        let remaining = scanner.rest();
        let Some(word) = remaining.first() else {
            if command.alone {
                return ran(path, given, Vec::new(), environment);
            }
            return Err(Refusal::MissingCommand);
        };
        let Some(next) = command
            .commands
            .iter()
            .find(|beneath| beneath.name.as_bytes() == word.as_bytes())
        else {
            return Err(Refusal::UnknownCommand {
                word: word.clone(),
                nearest: near(
                    word,
                    command
                        .commands
                        .iter()
                        .filter(|beneath| beneath.shown)
                        .map(|beneath| beneath.name),
                ),
            });
        };
        inherited.extend(
            command
                .flags
                .iter()
                .filter(|flag| flag.scope == Scope::Global),
        );
        path.push(next);
        rest = &remaining[1..];
    }
}

/// The run of the command at the end of `path`, given `given` and the
/// words `operands`: the operands assigned to its declared ones, the
/// variables of the flags not given read, the relations held.
fn ran(
    path: &[&'static Command],
    mut given: Vec<Given>,
    mut operands: Vec<OsString>,
    environment: &Environment,
) -> Result<Asked, Refusal> {
    let command = path[path.len() - 1];
    let assigned = distributed(command.operands, &mut operands)?;
    let read: Vec<&'static Flag> = path
        .iter()
        .flat_map(|command| command.flags.iter().copied())
        .collect();
    variables(&read, environment, &mut given)?;
    let invocation = Invocation {
        path: path.to_vec(),
        given,
        operands,
        assigned,
    };
    invocation.related()?;
    Ok(Asked::Run(invocation))
}

/// Whether `words`, read at a level whose scanner's table is `switches`,
/// name a command after their options: a word left once the options are
/// read, or any word after `--` where the options were ended above. A word
/// the table refuses names none: the scan of the level refuses it.
fn names_beneath(switches: &[Switch<usize>], words: &[OsString], sealed: bool) -> bool {
    if sealed {
        return !words.is_empty();
    }
    let mut probe = Scanner::new(switches, words, Order::RequireOrder);
    while let Some(item) = probe.next_before_operand() {
        if item.is_err() {
            return false;
        }
    }
    !probe.rest().is_empty()
}

/// The flags a level reads: its own, the global ones above, `--help`, and
/// at the root `--version`. A global flag a command names again is a name
/// twice in its table, which [`crate::faults`] finds: one flag has one
/// definition (CLI-035).
pub(crate) fn table_of(
    command: &'static Command,
    inherited: &[&'static Flag],
    root: bool,
) -> Vec<&'static Flag> {
    let mut table: Vec<&'static Flag> = command.flags.to_vec();
    table.extend_from_slice(inherited);
    table.push(&HELP);
    if root {
        table.push(&VERSION);
    }
    table
}

/// The scanner's table of `flags`, each keyed by its place.
pub(crate) fn switches(flags: &[&Flag]) -> Vec<Switch<usize>> {
    flags
        .iter()
        .enumerate()
        .map(|(key, flag)| Switch {
            short: flag.short,
            long: flag.long,
            takes: match flag.value {
                Value::Absent => Takes::Nothing,
                Value::Required(_) => Takes::Required,
                Value::Optional(_) => Takes::Optional,
            },
            key,
        })
        .collect()
}

/// One flag scanned: `--help` and `--version` answered, a whole flag named
/// by a prefix refused, its argument checked and a choice's made whole, the
/// rest kept.
fn take(
    flag: &'static Flag,
    argument: Option<OsString>,
    named: Named,
    path: &[&'static Command],
    given: &mut Vec<Given>,
) -> Result<Option<Asked>, Refusal> {
    if std::ptr::eq(flag, &raw const HELP) {
        return Ok(Some(Asked::Help(path.to_vec())));
    }
    if std::ptr::eq(flag, &raw const VERSION) {
        return Ok(Some(Asked::Version));
    }
    let source = match named {
        Named::Short(_) => Source::Letter,
        Named::Whole(_) => Source::Name,
        Named::Prefix(name) => {
            if flag.abbreviation == Abbreviation::Whole {
                return Err(Refusal::Abbreviated(name));
            }
            Source::Prefix
        }
    };
    let argument = match (argument, flag.argument()) {
        (Some(word), Some(declared)) => Some(checked(declared, word, || flag.spelled(), false)?),
        (argument, _) => argument,
    };
    given.push(Given {
        flag,
        argument,
        source,
    });
    Ok(None)
}

/// `word` checked as `argument` reads it: a choice's word made whole, any
/// other read by its type's check.
fn checked(
    argument: &Argument,
    word: OsString,
    of: impl Fn() -> String,
    operand: bool,
) -> Result<OsString, Refusal> {
    if let Kind::Choice(words) = argument.kind {
        return match argmatch(&word, words) {
            Matched::One(index) => Ok(OsString::from(
                words[index].first().copied().unwrap_or_default(),
            )),
            found => Err(Refusal::InvalidArgument {
                of: of(),
                operand,
                word,
                why: Why::Choices {
                    words,
                    ambiguous: found == Matched::Ambiguous,
                },
            }),
        };
    }
    match (argument.check)(&word) {
        Ok(()) => Ok(word),
        Err(unreadable) => Err(Refusal::InvalidArgument {
            of: of(),
            operand,
            word,
            why: Why::Unreadable(unreadable),
        }),
    }
}

/// The variables of the environment that stand for `flags` not given --
/// the flags of every command read, from the root to the last -- each
/// checked as its flag's argument.
fn variables(
    flags: &[&'static Flag],
    environment: &Environment,
    given: &mut Vec<Given>,
) -> Result<(), Refusal> {
    for flag in flags {
        let (Some(name), Some(argument)) = (flag.variable, flag.argument()) else {
            continue;
        };
        if given.iter().any(|one| std::ptr::eq(one.flag, *flag)) {
            continue;
        }
        if let Some(value) = environment.variables.get(name) {
            let value = checked(argument, value.clone(), || name.to_owned(), false)?;
            given.push(Given {
                flag,
                argument: Some(value),
                source: Source::Variable,
            });
        }
    }
    Ok(())
}

/// The names of `names` nearest `word`, by the one suggestion of atomos
/// ([`atomos_text_location::near`]): a word that is no UTF-8 is near none.
fn near(word: &OsStr, names: impl Iterator<Item = &'static str>) -> Vec<&'static str> {
    word.to_str().map_or_else(Vec::new, |word| {
        atomos_text_location::near::nearest(word, names)
    })
}

/// The scanner's refusal of a level reading `table`, with the long names
/// of the level nearest the long option it refused: of every long name
/// where it has none of the word, of those its prefix begins where it
/// begins several.
fn scanned(refused: Refused, table: &[&'static Flag]) -> Refusal {
    let nearest = match &refused {
        Refused::Unrecognised(given) => near(
            OsStr::from_bytes(
                given
                    .as_bytes()
                    .split(|byte| *byte == b'=')
                    .next()
                    .unwrap_or_default(),
            ),
            table.iter().filter_map(|flag| flag.long),
        ),
        Refused::Ambiguous { given, candidates } => near(
            OsStr::from_bytes(
                given
                    .as_bytes()
                    .split(|byte| *byte == b'=')
                    .next()
                    .unwrap_or_default(),
            ),
            candidates.iter().copied(),
        ),
        _ => Vec::new(),
    };
    Refusal::Scan(refused, nearest)
}

/// The operands given against those declared, by count, as GNU's `cp`
/// tells `SOURCE...` from `DEST` and as `[CONFIG] ENTRY` reads ([`places`]).
/// Each word is then checked as its operand reads it, a choice's made
/// whole. Returns, for each word, the place of the operand that took it.
fn distributed(declared: &[Operand], given: &mut [OsString]) -> Result<Vec<usize>, Refusal> {
    let assigned = places(declared, given.len());
    for (place, operand) in declared.iter().enumerate() {
        let taken = assigned.iter().filter(|taker| **taker == place).count();
        if taken == 0 && matches!(operand.arity, Arity::One | Arity::Some) {
            return Err(Refusal::MissingOperand(operand.argument.name));
        }
    }
    if let Some(extra) = given.get(assigned.len()) {
        return Err(Refusal::ExtraOperand(extra.clone()));
    }
    for (word, place) in given.iter_mut().zip(&assigned) {
        let operand = &declared[*place];
        *word = checked(
            &operand.argument,
            std::mem::take(word),
            || operand.argument.name.to_owned(),
            true,
        )?;
    }
    Ok(assigned)
}

/// The place of the declared operand each of `count` words goes to, in
/// order: each required operand is given its word first, the words to
/// spare go to the optional and repeated ones in order, and a word no
/// operand takes has none -- the list is then shorter than `count`. Where
/// fewer words are given than the required operands need, the first ones
/// take them.
pub(crate) fn places(declared: &[Operand], count: usize) -> Vec<usize> {
    let required = declared
        .iter()
        .filter(|operand| matches!(operand.arity, Arity::One | Arity::Some))
        .count();
    let mut spare = count.saturating_sub(required);
    let mut assigned = Vec::with_capacity(count);
    for (place, operand) in declared.iter().enumerate() {
        let takes = match operand.arity {
            Arity::One => 1,
            Arity::Optional => {
                let one = usize::from(spare > 0);
                spare -= one;
                one
            }
            Arity::Some => 1 + std::mem::take(&mut spare),
            Arity::Any => std::mem::take(&mut spare),
        };
        let left = count - assigned.len();
        assigned.extend(std::iter::repeat_n(place, takes.min(left)));
    }
    assigned
}

impl Invocation {
    /// The command to run.
    #[must_use]
    pub fn command(&self) -> &'static Command {
        self.path[self.path.len() - 1]
    }

    /// Whether `flag` was given, or its variable stands for it.
    #[must_use]
    pub fn flag(&self, flag: &Flag) -> bool {
        self.given
            .iter()
            .any(|given| std::ptr::eq(given.flag, flag))
    }

    /// Whether every flag given was named whole -- by its letter, its whole
    /// long name or its variable -- and none by a prefix: what every
    /// command line atomos writes holds.
    #[must_use]
    pub fn named_whole(&self) -> bool {
        self.given
            .iter()
            .all(|given| given.source != Source::Prefix)
    }

    /// The argument of the last `flag` given, else its default, read as
    /// `T`.
    ///
    /// # Errors
    ///
    /// `T` refuses it: a type the tree does not declare for the flag.
    pub fn value<T: FromArgument>(&self, flag: &Flag) -> Result<Option<T>, Unreadable> {
        self.last(flag)
            .and_then(|given| given.argument.as_deref())
            .or_else(|| flag.default.map(OsStr::new))
            .map(T::from_argument)
            .transpose()
    }

    /// A flag that takes an argument in its word only (`--yes[=NAME]`):
    /// not given, given alone, or given with its argument read as `T`.
    ///
    /// # Errors
    ///
    /// `T` refuses its argument.
    pub fn optional<T: FromArgument>(&self, flag: &Flag) -> Result<Option<Option<T>>, Unreadable> {
        let Some(last) = self.last(flag) else {
            return Ok(None);
        };
        last.argument
            .as_deref()
            .map(T::from_argument)
            .transpose()
            .map(Some)
    }

    /// Every argument given to `flag`, in order, read as `T`.
    ///
    /// # Errors
    ///
    /// The first argument `T` refuses.
    pub fn values<T: FromArgument>(&self, flag: &Flag) -> Result<Vec<T>, Unreadable> {
        self.given
            .iter()
            .filter(|given| std::ptr::eq(given.flag, flag))
            .filter_map(|given| given.argument.as_deref())
            .map(T::from_argument)
            .collect()
    }

    /// The words the declared operand at `place` took, read as `T`: none or
    /// one for a single operand, any number for a repeated one.
    ///
    /// # Errors
    ///
    /// The first word `T` refuses.
    pub fn operand<T: FromArgument>(&self, place: usize) -> Result<Vec<T>, Unreadable> {
        self.operands
            .iter()
            .zip(&self.assigned)
            .filter(|(_, taken)| **taken == place)
            .map(|(word, _)| T::from_argument(word))
            .collect()
    }

    /// The last `flag` given.
    fn last(&self, flag: &Flag) -> Option<&Given> {
        self.given
            .iter()
            .rev()
            .find(|given| std::ptr::eq(given.flag, flag))
    }

    /// The relations of the flags, of every command on the path.
    fn related(&self) -> Result<(), Refusal> {
        for relation in self.path.iter().flat_map(|command| command.relations) {
            match relation {
                Relation::Conflicts(left, right) => {
                    if self.flag(left) && self.flag(right) {
                        return Err(Refusal::Conflict(left.spelled(), right.spelled()));
                    }
                }
                Relation::Requires(needing, needed) => {
                    if self.flag(needing) && !self.flag(needed) {
                        return Err(Refusal::Requires(needing.spelled(), needed.spelled()));
                    }
                }
                Relation::AtLeastOne(flags) => {
                    if !flags.iter().any(|flag| self.flag(flag)) {
                        return Err(Refusal::Missing(
                            flags.iter().map(|flag| flag.spelled()).collect(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

impl Refusal {
    /// What the refusal says after `program: `, every line of it, without
    /// the last newline: glibc's line for what the scanner refused,
    /// coreutils' and gnulib's for the rest, every word quoted as gnulib's
    /// `quote` quotes it in the C locale.
    #[must_use]
    pub fn text(&self) -> Vec<u8> {
        let mut text = Vec::new();
        match self {
            Self::Scan(refused, _) => text.extend_from_slice(&refused.text()),
            Self::Abbreviated(name) => {
                text.extend_from_slice(
                    format!("you may not abbreviate the --{name} option").as_bytes(),
                );
            }
            Self::UnknownCommand { word, nearest } => {
                text.extend_from_slice(b"unknown command ");
                text.extend_from_slice(&quoted(word.as_bytes()));
                let quoted: Vec<String> = nearest.iter().map(|name| format!("'{name}'")).collect();
                let line = match quoted.as_slice() {
                    [] => String::new(),
                    [one] => format!("\nThe nearest command is {one}."),
                    [rest @ .., last] => {
                        format!("\nThe nearest commands are {} and {last}.", rest.join(", "))
                    }
                };
                text.extend_from_slice(line.as_bytes());
            }
            Self::MissingCommand => text.extend_from_slice(b"missing command"),
            Self::MissingOperand(name) => {
                text.extend_from_slice(
                    format!("missing {} operand", name.to_ascii_lowercase()).as_bytes(),
                );
            }
            Self::ExtraOperand(word) => {
                text.extend_from_slice(b"extra operand ");
                text.extend_from_slice(&quoted(word.as_bytes()));
            }
            Self::InvalidArgument {
                of,
                operand,
                word,
                why,
            } => {
                let ambiguous = matches!(
                    why,
                    Why::Choices {
                        ambiguous: true,
                        ..
                    }
                );
                text.extend_from_slice(if ambiguous {
                    b"ambiguous "
                } else {
                    b"invalid "
                });
                if *operand {
                    text.extend_from_slice(spoken(of).as_bytes());
                    text.push(b' ');
                    text.extend_from_slice(&quoted(word.as_bytes()));
                } else {
                    text.extend_from_slice(b"argument ");
                    text.extend_from_slice(&quoted(word.as_bytes()));
                    text.extend_from_slice(b" for ");
                    text.extend_from_slice(&quoted(of.as_bytes()));
                }
                match why {
                    Why::Unreadable(unreadable) => {
                        text.extend_from_slice(format!(": {unreadable}").as_bytes());
                    }
                    Why::Choices { words, .. } => {
                        text.extend_from_slice(b"\nValid arguments are:");
                        for group in *words {
                            text.extend_from_slice(b"\n  - ");
                            for (index, word) in group.iter().enumerate() {
                                if index > 0 {
                                    text.extend_from_slice(b", ");
                                }
                                text.extend_from_slice(&quoted(word.as_bytes()));
                            }
                        }
                    }
                }
            }
            Self::Conflict(left, right) => {
                text.extend_from_slice(
                    format!("options '{left}' and '{right}' are mutually exclusive").as_bytes(),
                );
            }
            Self::Requires(needing, needed) => {
                text.extend_from_slice(
                    format!("option '{needing}' requires '{needed}'").as_bytes(),
                );
            }
            Self::Missing(flags) => {
                let listed: Vec<String> = flags.iter().map(|flag| format!("'{flag}'")).collect();
                let line = match listed.as_slice() {
                    [one] => format!("missing option {one}"),
                    _ => format!("missing one of the options {}", listed.join(", ")),
                };
                text.extend_from_slice(line.as_bytes());
            }
        }
        text
    }
}

/// An operand's name in a person's words, as a refusal names it: its
/// placeholder in lower case, a hyphen or an underscore a space --
/// `EARLY-KEY` the early key, `SECONDS` the seconds.
fn spoken(name: &str) -> String {
    name.chars()
        .map(|character| match character {
            '-' | '_' => ' ',
            other => other.to_ascii_lowercase(),
        })
        .collect()
}

/// `word` quoted as gnulib's `quote` quotes it in the C locale
/// (`locale_quoting_style`): between apostrophes, an apostrophe and a
/// backslash escaped by a backslash, the C escapes for the controls that
/// have one, and every other byte that is no printable ASCII as three octal
/// digits after a backslash.
#[must_use]
pub fn quoted(word: &[u8]) -> Vec<u8> {
    let mut text = vec![b'\''];
    for byte in word {
        match byte {
            b'\x07' => text.extend_from_slice(b"\\a"),
            b'\x08' => text.extend_from_slice(b"\\b"),
            b'\x0c' => text.extend_from_slice(b"\\f"),
            b'\n' => text.extend_from_slice(b"\\n"),
            b'\r' => text.extend_from_slice(b"\\r"),
            b'\t' => text.extend_from_slice(b"\\t"),
            b'\x0b' => text.extend_from_slice(b"\\v"),
            b'\\' => text.extend_from_slice(b"\\\\"),
            b'\'' => text.extend_from_slice(b"\\'"),
            b' '..=b'~' => text.push(*byte),
            _ => text.extend_from_slice(format!("\\{byte:03o}").as_bytes()),
        }
    }
    text.push(b'\'');
    text
}

#[cfg(test)]
mod tests {
    use std::ffi::{OsStr, OsString};
    use std::os::unix::ffi::OsStrExt;

    use crate::grammar::{Argument, Arity, Command, Exit, Flag, Kind, Operand, Program, Relation};
    use crate::reader::{
        Asked, Environment, Error, Invocation, Refusal, Source, Why, quoted, read,
    };
    use crate::scan::{Order, Refused};
    use crate::value::Unreadable;

    static VERBOSE: Flag = Flag::long("verbose", "say everything").short(b'v').global();
    static YES: Flag = Flag::long("yes", "confirm")
        .may_take(Argument::new("NAME", Kind::Text))
        .global()
        .whole();
    static SETTINGS: Flag = Flag::long("settings", "the settings")
        .short(b's')
        .takes(Argument::new("FILE", Kind::Path));
    static SIZE: Flag = Flag::long("size", "a size")
        .takes(Argument::new("SIZE", Kind::Number))
        .variable("ATOMOS_SIZE")
        .default("8");
    static FORMAT: Flag = Flag::long("format", "a format").takes(Argument::new(
        "FORMAT",
        Kind::Choice(&[&["text"], &["json", "javascript"], &["table"]]),
    ));
    static RIGHT: Flag = Flag::long("right", "a right")
        .takes(Argument::new("RIGHT", Kind::Text))
        .repeated();
    static BESIDE: Flag = Flag::long("beside", "beside another system");
    static DISK: Flag = Flag::long("disk", "a disk").takes(Argument::new("DISK", Kind::Path));
    static KEY: Flag = Flag::long("key", "a key").takes(Argument::new("KEY", Kind::Text));
    static MAIL: Flag =
        Flag::long("mail", "a mail address").takes(Argument::new("MAIL", Kind::Text));
    static OK: Exit = Exit {
        status: 0,
        meaning: "if OK",
    };
    static USAGE: Exit = Exit {
        status: 2,
        meaning: "if the command line is wrong",
    };

    static INSTALL: Command = Command {
        flags: &[&SETTINGS, &SIZE, &FORMAT, &RIGHT, &BESIDE, &DISK],
        operands: &[
            Operand::new(Argument::new("CONFIG", Kind::Path), Arity::Optional, ""),
            Operand::new(
                Argument::new("MACHINE", Kind::Name("machine")),
                Arity::One,
                "",
            ),
        ],
        relations: &[
            Relation::Conflicts(&BESIDE, &DISK),
            Relation::Requires(&RIGHT, &SETTINGS),
        ],
        ..Command::named("install", "Install a machine")
    };
    static ADD: Command = Command {
        flags: &[&KEY, &MAIL],
        operands: &[
            Operand::new(Argument::new("NAME", Kind::Text), Arity::Some, ""),
            Operand::new(
                Argument::new("LEVEL", Kind::Choice(&[&["low"], &["high"]])),
                Arity::One,
                "",
            ),
        ],
        relations: &[
            Relation::AtLeastOne(&[&KEY, &MAIL]),
            Relation::AtLeastOne(&[&MAIL]),
        ],
        ..Command::named("add", "Add an administrator")
    };
    static POSIX: Command = Command {
        order: Order::RequireOrder,
        operands: &[Operand::new(
            Argument::new("WORD", Kind::Text),
            Arity::Any,
            "",
        )],
        ..Command::named("posix", "A command read in POSIX's order")
    };
    static REALM: Flag = Flag::long("realm", "the administrators' realm")
        .takes(Argument::new("REALM", Kind::Text))
        .variable("ATOMOS_REALM");
    static ADMIN: Command = Command {
        flags: &[&REALM],
        commands: &[&ADD],
        ..Command::named("admin", "The administrators")
    };
    static SECRET: Command = Command {
        shown: false,
        ..Command::named("insider", "Hidden")
    };
    static ROOT: Command = Command {
        flags: &[&VERBOSE, &YES],
        commands: &[&INSTALL, &ADMIN, &POSIX, &SECRET],
        ..Command::named("atomos", "Build machines")
    };
    static PROGRAM: Program = Program {
        root: &ROOT,
        usage: 2,
        exits: &[&OK, &USAGE],
    };

    fn words(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    fn asked(given: &[&str]) -> Result<Asked, Error> {
        read(&PROGRAM, &words(given), &Environment::default())
    }

    fn run(given: &[&str]) -> Invocation {
        match asked(given) {
            Ok(Asked::Run(invocation)) => invocation,
            Ok(Asked::Help(_) | Asked::Version) => panic!("{given:?} asked the help or version"),
            Err(error) => panic!("{given:?} refused: {:?}", error.refusal),
        }
    }

    fn refused(given: &[&str]) -> Refusal {
        match asked(given) {
            Err(error) => error.refusal,
            Ok(_) => panic!("{given:?} was read"),
        }
    }

    fn names(path: &[&Command]) -> Vec<&'static str> {
        path.iter().map(|command| command.name).collect()
    }

    /// Verifies: REQ-ARG-3. Technique: state-transition (a level that runs
    /// alone: no word after its options, a command named after none, after
    /// a global flag, after its own flag, after `--`, a help asked; a level
    /// that does not, left without a command). Oracle: specification
    /// (`git stash` runs alone; a flag of the level's own is the level's
    /// alone, so a command named after it does not take it).
    #[test]
    fn a_level_that_runs_alone_runs_where_no_command_is_named_and_keeps_its_flags() {
        static KEEP: Flag = Flag::long("keep", "keep what was staged");
        static LOUD: Flag = Flag::long("loud", "say more").global();
        static PUSH: Command = Command::named("push", "Put it away");
        static STASH: Command = Command {
            flags: &[&KEEP, &LOUD],
            commands: &[&PUSH],
            alone: true,
            ..Command::named("stash", "Put it away, or another verb")
        };
        static TOP: Command = Command {
            commands: &[&STASH, &ADMIN],
            ..Command::named("git", "A program")
        };
        static STASHING: Program = Program {
            root: &TOP,
            usage: 2,
            exits: &[],
        };
        let read = |given: &[&str]| read(&STASHING, &words(given), &Environment::default());
        let Ok(Asked::Run(alone)) = read(&["stash", "--keep", "--loud"]) else {
            panic!("stash alone is no run");
        };
        assert_eq!(names(&alone.path), ["git", "stash"]);
        assert!(alone.flag(&KEEP) && alone.flag(&LOUD));
        let Ok(Asked::Run(bare)) = read(&["stash"]) else {
            panic!("stash with nothing is no run");
        };
        assert_eq!(
            (names(&bare.path), bare.given.len()),
            (vec!["git", "stash"], 0)
        );
        let Ok(Asked::Run(pushed)) = read(&["stash", "--loud", "push"]) else {
            panic!("a global flag before the command is refused");
        };
        assert_eq!(names(&pushed.path), ["git", "stash", "push"]);
        assert!(pushed.flag(&LOUD));
        let Ok(Asked::Run(sealed)) = read(&["stash", "--", "push"]) else {
            panic!("a command after -- is refused");
        };
        assert_eq!(names(&sealed.path), ["git", "stash", "push"]);
        // Options ended above the command: every word after is a command or
        // an operand, so `push` is named beneath, and nothing runs alone.
        let Ok(Asked::Run(above)) = read(&["--", "stash", "push"]) else {
            panic!("a command beneath, options ended above, is refused");
        };
        assert_eq!(names(&above.path), ["git", "stash", "push"]);
        let Ok(Asked::Run(above_alone)) = read(&["--", "stash"]) else {
            panic!("stash alone, options ended above, is no run");
        };
        assert_eq!(names(&above_alone.path), ["git", "stash"]);
        let refused = read(&["stash", "--keep", "push"])
            .map(|_| ())
            .map_err(|error| error.refusal);
        assert!(
            matches!(&refused, Err(Refusal::Scan(Refused::Unrecognised(word), _)) if word == "keep"),
            "{refused:?}"
        );
        let refused = read(&["stash", "--bogus"])
            .map(|_| ())
            .map_err(|error| error.refusal);
        assert!(
            matches!(&refused, Err(Refusal::Scan(Refused::Unrecognised(word), _)) if word == "bogus"),
            "{refused:?}"
        );
        assert!(
            matches!(read(&["stash", "--help", "push"]), Ok(Asked::Help(path)) if path.len() == 2)
        );
        let refused = read(&["admin"]).map(|_| ()).map_err(|error| error.refusal);
        assert_eq!(refused, Err(Refusal::MissingCommand));
    }

    /// Verifies: REQ-ARG-2. Technique: partition (an unknown, an ambiguous
    /// and a misspelt long option, a letter). Oracle: specification (the
    /// one suggestion of atomos, `atomos_text_location::near`, over the
    /// names the level takes; the report GNU's words, naming none).
    #[test]
    fn a_refused_option_names_its_nearest_by_the_one_suggestion() {
        static KEEP: Flag = Flag::long("keep", "keep it");
        static KEEPS: Flag = Flag::long("keeps", "keep them");
        static KEEPER: Command = Command {
            flags: &[&KEEP, &KEEPS],
            ..Command::named("keeper", "Keep things")
        };
        static KEEPING: Program = Program {
            root: &KEEPER,
            usage: 2,
            exits: &[],
        };
        let error = |given: &[&str]| match asked(given) {
            Err(error) => error,
            Ok(_) => panic!("{given:?} was read"),
        };
        let misspelt = error(&["install", "--setings=s.yaml", "m"]);
        assert_eq!(
            misspelt.refusal,
            Refusal::Scan(
                Refused::Unrecognised(OsString::from("setings=s.yaml")),
                vec!["settings"]
            )
        );
        assert_eq!(
            misspelt.nearest(),
            ["settings"],
            "the argument is no part of the name"
        );
        assert_eq!(
            misspelt.report(OsStr::new("atomos")),
            b"atomos: unrecognized option '--setings=s.yaml'\nTry 'atomos install --help' for more information.\n",
            "the report stays GNU's, byte for byte"
        );
        assert_eq!(
            error(&["--verbsoe", "install", "m"]).nearest(),
            ["verbose"],
            "a global flag at the root, two letters swapped"
        );
        assert_eq!(
            error(&["install", "--yse", "m"]).nearest(),
            ["yes"],
            "a global flag of the level above, beneath"
        );
        assert!(
            error(&["install", "--frobnicate", "m"])
                .nearest()
                .is_empty(),
            "a name far from every one"
        );
        let far = error(&["install", "--s=1", "m"]);
        assert!(matches!(
            far.refusal,
            Refusal::Scan(Refused::Ambiguous { .. }, _)
        ));
        assert!(
            far.nearest().is_empty(),
            "`s` is more than two letters from each"
        );
        let Err(ambiguous) = read(&KEEPING, &words(&["--kee=x"]), &Environment::default()) else {
            panic!("--kee is ambiguous");
        };
        assert!(matches!(
            ambiguous.refusal,
            Refusal::Scan(Refused::Ambiguous { .. }, _)
        ));
        assert_eq!(
            ambiguous.nearest(),
            ["keep"],
            "of the names the prefix begins, the nearest"
        );
        assert!(
            error(&["install", "-z", "m"]).nearest().is_empty(),
            "a letter has none"
        );
    }

    /// Verifies: REQ-ARG-2. Technique: partition (a misspelt, a far and a
    /// hidden command, a word of no UTF-8, a refusal of no word). Oracle:
    /// specification (the one suggestion of atomos over the commands
    /// shown).
    #[test]
    fn a_refused_command_names_its_nearest_by_the_one_suggestion() {
        let error = |given: &[&str]| match asked(given) {
            Err(error) => error,
            Ok(_) => panic!("{given:?} was read"),
        };
        assert_eq!(
            refused(&["admin", "ad"]),
            Refusal::UnknownCommand {
                word: OsString::from("ad"),
                nearest: vec!["add"],
            }
        );
        assert_eq!(
            refused(&["posx"]),
            Refusal::UnknownCommand {
                word: OsString::from("posx"),
                nearest: vec!["posix"],
            }
        );
        assert_eq!(
            read(
                &PROGRAM,
                &[OsString::from(OsStr::from_bytes(b"instal\xff"))],
                &Environment::default()
            )
            .map(|_| ())
            .map_err(|error| error.refusal),
            Err(Refusal::UnknownCommand {
                word: OsString::from(OsStr::from_bytes(b"instal\xff")),
                nearest: Vec::new(),
            }),
            "a word of no UTF-8 is near nothing"
        );
        assert_eq!(
            error(&["instal"]).nearest(),
            ["install"],
            "an unknown command's nearest, its refusal's"
        );
        assert!(
            error(&["install"]).nearest().is_empty(),
            "a refusal of no word has none"
        );
    }

    /// Verifies: REQ-ARG-3. Technique: state-transition (each level, each
    /// way out of it). Oracle: specification (commands whole, read up to
    /// their word; global flags before and after it).
    #[test]
    fn the_tree_is_read_level_by_level_and_a_command_s_word_only_whole() {
        let invocation = run(&["-v", "install", "m", "--yes=sda", "-s", "s.yaml"]);
        assert_eq!(names(&invocation.path), ["atomos", "install"]);
        assert_eq!(invocation.command().name, "install");
        assert!(invocation.flag(&VERBOSE));
        assert!(invocation.flag(&YES));
        assert_eq!(
            invocation.optional::<String>(&YES),
            Ok(Some(Some("sda".to_owned())))
        );
        assert_eq!(
            invocation.value::<String>(&SETTINGS),
            Ok(Some("s.yaml".to_owned()))
        );
        assert_eq!(invocation.operands, words(&["m"]));
        assert_eq!(
            refused(&["inst"]),
            Refusal::UnknownCommand {
                word: OsString::from("inst"),
                nearest: Vec::new(),
            },
            "a prefix three letters short is no suggestion: one threshold, the configuration's"
        );
        assert_eq!(
            refused(&["instal"]),
            Refusal::UnknownCommand {
                word: OsString::from("instal"),
                nearest: vec!["install"],
            }
        );
        assert_eq!(
            refused(&["insider2"]),
            Refusal::UnknownCommand {
                word: OsString::from("insider2"),
                nearest: Vec::new(),
            },
            "a hidden command is never suggested"
        );
        assert_eq!(
            refused(&["frobnicate"]),
            Refusal::UnknownCommand {
                word: OsString::from("frobnicate"),
                nearest: Vec::new(),
            }
        );
        assert_eq!(refused(&["-v"]), Refusal::MissingCommand);
        assert_eq!(refused(&["admin"]), Refusal::MissingCommand);
        assert!(
            matches!(
                refused(&["--settings=s", "install", "m"]),
                Refusal::Scan(Refused::Unrecognised(word), _) if word == "settings=s"
            ),
            "a command's flag before its word is no flag of the level above"
        );
        assert_eq!(names(&run(&["insider"]).path), ["atomos", "insider"]);
        let deep = run(&["admin", "add", "-v", "name", "low", "--mail", "m"]);
        assert_eq!(names(&deep.path), ["atomos", "admin", "add"]);
        assert!(
            deep.flag(&VERBOSE),
            "a global flag reaches every level beneath"
        );
    }

    /// Verifies: REQ-ARG-3, REQ-ARG-6. Technique: state-transition.
    /// Oracle: specification (GNU's `--help` acts where it stands: a
    /// refusal before it wins, nothing after it is read).
    #[test]
    fn help_and_version_act_where_they_stand() {
        let Ok(Asked::Help(path)) = asked(&["--help"]) else {
            panic!("--help asks the root's help");
        };
        assert_eq!(names(&path), ["atomos"]);
        let Ok(Asked::Help(path)) = asked(&["admin", "--help", "--bogus"]) else {
            panic!("admin --help asks admin's help");
        };
        assert_eq!(names(&path), ["atomos", "admin"]);
        let Ok(Asked::Help(path)) = asked(&["install", "x", "y", "z", "--he"]) else {
            panic!("a prefix of --help asks the help, the operands unread");
        };
        assert_eq!(names(&path), ["atomos", "install"]);
        assert!(matches!(
            asked(&["--version", "install"]),
            Ok(Asked::Version)
        ));
        assert!(matches!(
            refused(&["--bogus", "--help"]),
            Refusal::Scan(Refused::Unrecognised(word), _) if word == "bogus"
        ));
        assert_eq!(
            refused(&["install", "--size", "x", "--help"]),
            Refusal::InvalidArgument {
                of: "--size".to_owned(),
                operand: false,
                word: OsString::from("x"),
                why: Why::Unreadable(Unreadable::because("write a whole number")),
            },
            "an argument is checked where it stands, before a later --help"
        );
        assert!(
            matches!(
                refused(&["install", "--version"]),
                Refusal::Scan(Refused::Unrecognised(word), _) if word == "version"
            ),
            "--version is the program's, at its root"
        );
    }

    /// Verifies: REQ-ARG-5. Technique: partition. Oracle: specification
    /// (GNU rm: "you may not abbreviate the --no-preserve-root option").
    #[test]
    fn a_whole_flag_is_refused_by_a_prefix_and_every_other_flag_taken_by_one() {
        assert_eq!(
            refused(&["--ye", "install", "m"]),
            Refusal::Abbreviated("yes")
        );
        assert_eq!(
            refused(&["install", "m", "--y=sda"]),
            Refusal::Abbreviated("yes")
        );
        let whole = run(&["install", "m", "--yes", "--settings", "s"]);
        assert!(whole.named_whole());
        assert_eq!(whole.optional::<String>(&YES), Ok(Some(None)));
        let prefixed = run(&["install", "m", "--sett", "s", "--verb"]);
        assert!(!prefixed.named_whole());
        assert_eq!(
            prefixed
                .given
                .iter()
                .map(|given| given.source)
                .collect::<Vec<_>>(),
            [Source::Prefix, Source::Prefix]
        );
        let letters = run(&["install", "m", "-vs", "s"]);
        assert!(letters.named_whole());
        assert_eq!(letters.given[0].source, Source::Letter);
        assert_eq!(
            run(&["install", "m", "--settings=s"]).given[0].source,
            Source::Name
        );
    }

    /// Verifies: REQ-ARG-4. Technique: partition. Oracle: specification
    /// (gnulib argmatch: a prefix of one value, its synonyms, the lines of
    /// a refusal).
    #[test]
    fn a_choice_is_made_whole_from_a_prefix_or_refused_with_its_values() {
        let invocation = run(&["install", "m", "--format=j"]);
        assert_eq!(invocation.given[0].argument, Some(OsString::from("json")));
        assert_eq!(
            run(&["install", "m", "--format", "javascript"]).given[0].argument,
            Some(OsString::from("json")),
            "a synonym is its value's first word"
        );
        assert_eq!(
            refused(&["install", "m", "--format=t"]),
            Refusal::InvalidArgument {
                of: "--format".to_owned(),

                operand: false,
                word: OsString::from("t"),
                why: Why::Choices {
                    words: &[&["text"], &["json", "javascript"], &["table"]],
                    ambiguous: true,
                },
            }
        );
        assert_eq!(
            refused(&["install", "m", "--format=x"]).text(),
            b"invalid argument 'x' for '--format'\nValid arguments are:\n  - 'text'\n  - 'json', 'javascript'\n  - 'table'"
        );
        assert_eq!(
            refused(&["install", "m", "--format="]).text(),
            b"ambiguous argument '' for '--format'\nValid arguments are:\n  - 'text'\n  - 'json', 'javascript'\n  - 'table'"
        );
        let operand = run(&["admin", "add", "n", "h", "--mail", "m"]);
        assert_eq!(operand.operand::<String>(1), Ok(vec!["high".to_owned()]));
        assert_eq!(
            refused(&["admin", "add", "n", "x", "--mail", "m"]).text(),
            b"invalid level 'x'\nValid arguments are:\n  - 'low'\n  - 'high'"
        );
    }

    /// Verifies: REQ-ARG-6. Technique: boundary (none, one, the most, one
    /// too many). Oracle: specification (`[CONFIG] MACHINE` and `NAME...
    /// LEVEL` given out by count, as GNU's cp tells its sources from its
    /// destination).
    #[test]
    fn operands_are_given_to_the_declared_ones_by_count() {
        assert_eq!(refused(&["install"]), Refusal::MissingOperand("MACHINE"));
        let one = run(&["install", "m"]);
        assert_eq!(one.assigned, [1]);
        assert_eq!(one.operand::<String>(0), Ok(Vec::new()));
        assert_eq!(one.operand::<String>(1), Ok(vec!["m".to_owned()]));
        let two = run(&["install", "c", "m"]);
        assert_eq!(two.assigned, [0, 1]);
        assert_eq!(two.operand::<String>(0), Ok(vec!["c".to_owned()]));
        assert_eq!(
            refused(&["install", "c", "m", "x"]),
            Refusal::ExtraOperand(OsString::from("x"))
        );
        assert_eq!(
            refused(&["install", "", "m"]),
            Refusal::InvalidArgument {
                of: "CONFIG".to_owned(),

                operand: true,
                word: OsString::new(),
                why: Why::Unreadable(Unreadable::because("an empty path")),
            }
        );
        assert_eq!(
            refused(&["admin", "add", "--mail", "m"]),
            Refusal::MissingOperand("NAME")
        );
        assert_eq!(
            refused(&["admin", "add", "n", "--mail", "m"]),
            Refusal::MissingOperand("LEVEL")
        );
        let many = run(&["admin", "add", "a", "b", "c", "low", "--mail", "m"]);
        assert_eq!(many.assigned, [0, 0, 0, 1]);
        assert_eq!(
            many.operand::<String>(0),
            Ok(vec!["a".to_owned(), "b".to_owned(), "c".to_owned()])
        );
        assert_eq!(
            many.operand::<u8>(0),
            Err(Unreadable::because("write a whole number from 0 to 255")),
            "a type the tree does not declare refuses the word"
        );
    }

    /// Verifies: REQ-ARG-6. Technique: decision-table (each relation held
    /// and broken). Oracle: specification.
    #[test]
    fn the_relations_of_the_flags_are_held_after_the_words() {
        assert_eq!(
            refused(&["install", "m", "--beside", "--disk", "d"]),
            Refusal::Conflict("--beside".to_owned(), "--disk".to_owned())
        );
        assert_eq!(
            refused(&["install", "m", "--right", "r"]),
            Refusal::Requires("--right".to_owned(), "--settings".to_owned())
        );
        let held = run(&[
            "install",
            "m",
            "--right",
            "a",
            "--right=b",
            "-s",
            "s",
            "--beside",
        ]);
        assert_eq!(
            held.values::<String>(&RIGHT),
            Ok(vec!["a".to_owned(), "b".to_owned()])
        );
        assert_eq!(
            held.value::<String>(&RIGHT),
            Ok(Some("b".to_owned())),
            "the last counts"
        );
        assert_eq!(
            refused(&["admin", "add", "n", "low"]),
            Refusal::Missing(vec!["--key".to_owned(), "--mail".to_owned()])
        );
        assert_eq!(
            refused(&["admin", "add", "n", "low", "--key", "k"]),
            Refusal::Missing(vec!["--mail".to_owned()])
        );
        assert!(run(&["admin", "add", "n", "low", "--mail", "m"]).flag(&MAIL));
    }

    /// Verifies: REQ-ARG-7. Technique: decision-table (flag, variable,
    /// default; each present or not). Oracle: specification (CLI-031: the
    /// flag over the variable, the variable over the default).
    #[test]
    fn a_flag_wins_over_its_variable_and_the_variable_over_the_default() {
        let mut environment = Environment::default();
        let read_with = |given: &[&str], environment: &Environment| match read(
            &PROGRAM,
            &words(given),
            environment,
        ) {
            Ok(Asked::Run(invocation)) => invocation,
            Ok(Asked::Help(_) | Asked::Version) => panic!("{given:?} asked the help"),
            Err(error) => panic!("{given:?} refused: {:?}", error.refusal),
        };
        assert_eq!(
            read_with(&["install", "m"], &environment).value::<u64>(&SIZE),
            Ok(Some(8))
        );
        environment
            .variables
            .insert("ATOMOS_SIZE".to_owned(), OsString::from("16"));
        let by_variable = read_with(&["install", "m"], &environment);
        assert_eq!(by_variable.value::<u64>(&SIZE), Ok(Some(16)));
        assert_eq!(by_variable.given[0].source, Source::Variable);
        assert!(by_variable.named_whole());
        environment
            .variables
            .insert("ATOMOS_REALM".to_owned(), OsString::from("north"));
        assert_eq!(
            read_with(&["admin", "add", "ada", "low", "--mail", "m"], &environment)
                .value::<String>(&REALM),
            Ok(Some("north".to_owned())),
            "a variable of a flag of a command above the last is read"
        );
        assert_eq!(
            read_with(&["install", "m", "--size=32"], &environment).value::<u64>(&SIZE),
            Ok(Some(32))
        );
        environment
            .variables
            .insert("ATOMOS_SIZE".to_owned(), OsString::from("big"));
        let refusal = read(&PROGRAM, &words(&["install", "m"]), &environment)
            .map(|_| ())
            .expect_err("a variable is checked as its flag's argument");
        assert_eq!(
            refusal.refusal,
            Refusal::InvalidArgument {
                of: "ATOMOS_SIZE".to_owned(),

                operand: false,
                word: OsString::from("big"),
                why: Why::Unreadable(Unreadable::because("write a whole number")),
            }
        );
        assert_eq!(run(&["install", "m"]).value::<u64>(&SETTINGS), Ok(None));
        assert_eq!(run(&["install", "m"]).optional::<String>(&YES), Ok(None));
    }

    /// Verifies: REQ-ARG-7. Technique: partition. Oracle: specification
    /// (`POSIXLY_CORRECT`; a `--` before a command's word).
    #[test]
    fn posix_s_order_and_a_double_dash_make_the_later_words_operands() {
        let environment = Environment {
            posixly_correct: true,
            ..Environment::default()
        };
        let Err(error) = read(
            &PROGRAM,
            &words(&["install", "m", "--size", "1"]),
            &environment,
        ) else {
            panic!("under POSIXLY_CORRECT the words after an operand are operands");
        };
        assert_eq!(
            error.refusal,
            Refusal::ExtraOperand(OsString::from("1")),
            "MACHINE takes `--size`, as GNU's programs take a later option as an operand"
        );
        assert_eq!(run(&["posix", "a", "-v"]).operands, words(&["a", "-v"]));
        assert_eq!(run(&["posix", "-v", "a"]).operands, words(&["a"]));
        let sealed = run(&["-v", "--", "posix", "-v", "--help"]);
        assert_eq!(sealed.operands, words(&["-v", "--help"]));
        assert_eq!(
            refused(&["--", "admin", "add", "--mail", "m", "low"]),
            Refusal::Missing(vec!["--key".to_owned(), "--mail".to_owned()]),
            "after `--` a word that looks like a flag is an operand, at every level beneath"
        );
        assert_eq!(
            refused(&["--", "admin", "add"]),
            Refusal::MissingOperand("NAME")
        );
    }

    /// Verifies: REQ-ARG-7. Technique: decision-table (a command of GNU's
    /// order and one that permutes always, each with `POSIXLY_CORRECT` set
    /// and unset). Oracle: specification (getopt(3): the variable ends the
    /// options at the first operand; libtest's grammar reads them among its
    /// filters whatever it says).
    #[test]
    fn the_variable_orders_every_command_but_one_that_permutes_always() {
        static EXACT: Flag = Flag::long("exact", "match whole");
        static FILTERS: &[Operand] = &[Operand::new(
            Argument::new("FILTER", Kind::Text),
            Arity::Any,
            "",
        )];
        static GNU: Command = Command {
            flags: &[&EXACT],
            operands: FILTERS,
            ..Command::named("gnu", "GNU's order")
        };
        static LIBTEST: Command = Command {
            flags: &[&EXACT],
            operands: FILTERS,
            order: Order::PermuteAlways,
            ..Command::named("libtest", "libtest's grammar")
        };
        for (root, posixly_correct, exact, filters) in [
            (&GNU, false, true, &["name"][..]),
            (&GNU, true, false, &["name", "--exact"][..]),
            (&LIBTEST, false, true, &["name"][..]),
            (&LIBTEST, true, true, &["name"][..]),
        ] {
            let program = Program {
                root,
                usage: 2,
                exits: &[],
            };
            let environment = Environment {
                posixly_correct,
                ..Environment::default()
            };
            let Ok(Asked::Run(invocation)) =
                read(&program, &words(&["name", "--exact"]), &environment)
            else {
                panic!("{} under {posixly_correct}: no run", root.name);
            };
            assert_eq!(
                (invocation.flag(&EXACT), invocation.operands),
                (exact, words(filters)),
                "{} with POSIXLY_CORRECT {posixly_correct}",
                root.name
            );
        }
    }

    /// Verifies: REQ-ARG-2. Technique: partition (each refusal's form).
    /// Oracle: specification (glibc's line, coreutils' and gnulib's
    /// wording, GNU's pointer to `--help`).
    #[test]
    fn every_refusal_is_reported_in_gnu_s_words_with_the_pointer_to_its_help() {
        let Err(error) = asked(&["admin", "add", "-z"]) else {
            panic!("-z is no flag");
        };
        assert_eq!(error.status, 2);
        assert_eq!(
            error.report(OsStr::new("/usr/bin/atomos")),
            b"/usr/bin/atomos: invalid option -- 'z'\nTry '/usr/bin/atomos admin add --help' for more information.\n"
        );
        assert_eq!(error.to_string(), "invalid option -- 'z'");
        let cases: &[(Refusal, &[u8])] = &[
            (
                Refusal::Abbreviated("yes"),
                b"you may not abbreviate the --yes option",
            ),
            (
                Refusal::InvalidArgument {
                    of: "--size".to_owned(),
                    operand: false,
                    word: OsString::from("big"),
                    why: Why::Unreadable(Unreadable::because("write a whole number")),
                },
                b"invalid argument 'big' for '--size': write a whole number",
            ),
            (
                Refusal::InvalidArgument {
                    of: "SECONDS".to_owned(),
                    operand: true,
                    word: OsString::from("1.5"),
                    why: Why::Unreadable(Unreadable::because(
                        "write a duration, such as 61 or 61s",
                    )),
                },
                b"invalid seconds '1.5': write a duration, such as 61 or 61s",
            ),
            (
                Refusal::InvalidArgument {
                    of: "EARLY-KEY".to_owned(),
                    operand: true,
                    word: OsString::from("w"),
                    why: Why::Choices {
                        words: &[&["with"], &["without"]],
                        ambiguous: true,
                    },
                },
                b"ambiguous early key 'w'\nValid arguments are:\n  - 'with'\n  - 'without'",
            ),
            (Refusal::MissingCommand, b"missing command"),
            (
                Refusal::MissingOperand("MACHINE"),
                b"missing machine operand",
            ),
            (
                Refusal::ExtraOperand(OsString::from("it's")),
                b"extra operand 'it\\'s'",
            ),
            (
                Refusal::Conflict("--beside".to_owned(), "--disk".to_owned()),
                b"options '--beside' and '--disk' are mutually exclusive",
            ),
            (
                Refusal::Requires("--right".to_owned(), "--settings".to_owned()),
                b"option '--right' requires '--settings'",
            ),
            (
                Refusal::Missing(vec!["--mail".to_owned()]),
                b"missing option '--mail'",
            ),
            (
                Refusal::Missing(vec!["--key".to_owned(), "--mail".to_owned()]),
                b"missing one of the options '--key', '--mail'",
            ),
        ];
        for (refusal, said) in cases {
            assert_eq!(refusal.text(), *said, "{refusal:?}");
        }
        assert_eq!(Refusal::MissingCommand.to_string(), "missing command");
    }

    /// Verifies: REQ-ARG-2. Technique: partition (none near, one, two,
    /// three). Oracle: specification (the unknown command in GNU's words,
    /// then the nearest, as a person lists them).
    #[test]
    fn an_unknown_command_is_said_with_its_nearest() {
        let cases: &[(Refusal, &[u8])] = &[
            (
                Refusal::UnknownCommand {
                    word: OsString::from("instal"),
                    nearest: vec!["install"],
                },
                b"unknown command 'instal'\nThe nearest command is 'install'.",
            ),
            (
                Refusal::UnknownCommand {
                    word: OsString::from("zzz"),
                    nearest: Vec::new(),
                },
                b"unknown command 'zzz'",
            ),
            (
                Refusal::UnknownCommand {
                    word: OsString::from("ad"),
                    nearest: vec!["add", "ask"],
                },
                b"unknown command 'ad'\nThe nearest commands are 'add' and 'ask'.",
            ),
            (
                Refusal::UnknownCommand {
                    word: OsString::from("a"),
                    nearest: vec!["ab", "ac", "ad"],
                },
                b"unknown command 'a'\nThe nearest commands are 'ab', 'ac' and 'ad'.",
            ),
        ];
        for (refusal, said) in cases {
            assert_eq!(refusal.text(), *said, "{refusal:?}");
        }
    }

    /// Verifies: REQ-ARG-2. Technique: partition (every class of byte).
    /// Oracle: specification (gnulib `quotearg.c`, `locale_quoting_style` in
    /// the C locale; GNU ls 9.7 says `'x\ny\\z\303\251'` for those bytes).
    #[test]
    fn a_word_is_quoted_as_gnulib_quotes_it_in_the_c_locale() {
        assert_eq!(quoted(b"plain words"), b"'plain words'");
        assert_eq!(quoted(b"it's"), b"'it\\'s'");
        assert_eq!(quoted(b"x\ny\\z\xc3\xa9"), b"'x\\ny\\\\z\\303\\251'");
        assert_eq!(
            quoted(b"\x07\x08\x0c\r\t\x0b\x01\x7f"),
            b"'\\a\\b\\f\\r\\t\\v\\001\\177'"
        );
        assert_eq!(quoted(b""), b"''");
    }

    /// Verifies: REQ-ARG-7. Technique: partition. Oracle: specification
    /// (the process's environment, for the variables the tree names).
    #[test]
    fn the_process_s_environment_is_read_for_the_variables_its_tree_names() {
        static PATH: Flag = Flag::long("path", "a search path")
            .takes(Argument::new("PATH", Kind::Text))
            .variable("PATH");
        static NEVER: Flag = Flag::long("never", "a variable nobody sets")
            .takes(Argument::new("NEVER", Kind::Text))
            .variable("ATOMOS_ARGUMENTS_A_VARIABLE_NOBODY_SETS");
        static BENEATH: Command = Command {
            flags: &[&NEVER],
            ..Command::named("beneath", "Beneath")
        };
        static TOP: Command = Command {
            flags: &[&PATH],
            commands: &[&BENEATH],
            ..Command::named("top", "Top")
        };
        static VARIABLES: Program = Program {
            root: &TOP,
            usage: 2,
            exits: &[&USAGE],
        };
        let environment = Environment::of_process(&VARIABLES);
        assert_eq!(
            environment.variables.keys().collect::<Vec<_>>(),
            ["PATH"],
            "the test's own environment has a PATH, and nobody sets the other"
        );
        assert_eq!(
            environment.variables.get("PATH"),
            std::env::var_os("PATH").as_ref()
        );
    }
}
