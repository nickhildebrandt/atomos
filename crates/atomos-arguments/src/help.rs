// SPDX-License-Identifier: MIT OR Apache-2.0

//! `--help`, written from the tree as one document per command and rendered
//! twice: for the terminal in the GNU Coding Standards' layout ("--help",
//! 4.8.2, and coreutils' own), and as Markdown for the manual's command
//! reference -- the same sections in the same order with the same text, so
//! that neither rendering decides anything of its own (clarity round 17,
//! A17-7).
//!
//! A document holds the usage line, the summary, the description with the
//! manual's pages it sends a person to, by their titles; the options with
//! their letters and long names; the global options of the commands above,
//! one short line each, their whole text on the page of the command that
//! declares them; the development options under a heading of their own; the
//! operands; the commands beneath, in their groups where the level has
//! groups; every exit status the command gives with its meaning; the
//! examples; and the web address of the command's own page last.

use std::fmt::Write as _;

use atomos_terminal_text::{Margins, width, wrap};

use crate::grammar::{
    Argument, Arity, Command, Flag, Group, Heading, Kind, Program, Scope, Tier, Value,
};
use crate::reader::{HELP, VERSION};

/// Where an option's help begins, as coreutils aligns it.
const COLUMN: usize = 30;

/// The width the help is written to: a line of a terminal of eighty columns
/// with its last left free, as coreutils' help keeps it.
const WIDTH: usize = 79;

/// Where an example's words stand beneath its command line.
const SAYS: usize = 6;

/// One command's help: what both renderings are written from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// The usage line without its `Usage: `: the command's path, then
    /// `[OPTION]...`, then its operands or its commands as they are taken.
    pub usage: String,
    /// What it does, one line, as written in the tree.
    pub summary: &'static str,
    /// The paragraphs beneath the summary: the description's, then one
    /// naming the manual's pages the help sends a person to.
    pub description: Vec<String>,
    /// The sections that follow, in their order.
    pub sections: Vec<Section>,
    /// The web address of the command's own page, the last line.
    pub address: Option<&'static str>,
}

/// A section of a document: its part and its rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// Which part of the help it is.
    pub part: Part,
    /// Its rows, in order.
    pub rows: Vec<Row>,
}

/// A part of the help.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    /// The command's own options, `--help` and, at the root, `--version`:
    /// under no heading on the terminal, as GNU's help has them, with GNU's
    /// note on mandatory arguments where it holds.
    Options {
        /// Whether a long option's argument is also a letter's.
        mandatory: bool,
    },
    /// The global options of the commands above, one short line each.
    Globals,
    /// The options for developing the program (CLI-075).
    Development,
    /// The operands.
    Operands,
    /// The commands beneath, of one group or of none.
    Commands(Option<&'static str>),
    /// Every exit status it gives.
    Exits,
    /// How it is used.
    Examples,
}

/// One row of a section: what it names, as the terminal's left column
/// writes it, and what is said of it -- the first paragraph on the row,
/// each further one beneath it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// What the row names: `-s, --settings=FILE`, an operand's name, a
    /// command's word, an exit status, an example's command line.
    pub term: String,
    /// What is said of it, paragraph by paragraph.
    pub text: Vec<String>,
}

impl Part {
    /// The heading the part stands under: GNU's words, and a group's own.
    #[must_use]
    pub const fn heading(&self) -> &'static str {
        match self {
            Self::Options { .. } => "Options",
            Self::Globals => "Global options",
            Self::Development => "Development options",
            Self::Operands => "Operands",
            Self::Commands(Some(group)) => group,
            Self::Commands(None) => "Commands",
            Self::Exits => "Exit status",
            Self::Examples => "Examples",
        }
    }
}

/// GNU's note over options whose long form takes an argument a letter
/// takes too.
const MANDATORY: &str = "Mandatory arguments to long options are mandatory for short options too.";

/// The help of the command at the end of `path`, a path the reader gave
/// ([`crate::Asked::Help`]) beginning at `program`'s root, for the
/// terminal.
#[must_use]
pub fn help(program: &Program, path: &[&Command]) -> String {
    terminal(&document(program, path))
}

/// The document of the command at the end of `path`.
#[must_use]
pub fn document(program: &Program, path: &[&Command]) -> Document {
    let root = [program.root];
    let path = if path.is_empty() { &root[..] } else { path };
    let command = path[path.len() - 1];
    let mut description: Vec<String> = paragraphs(command.description);
    let titles: Vec<String> = command
        .see
        .iter()
        .map(|page| format!("'{}'", page.title()))
        .collect();
    let pages = match titles.as_slice() {
        [] => None,
        [one] => Some(format!("the manual's page {one}")),
        [rest @ .., last] => Some(format!("the manual's pages {} and {last}", rest.join(", "))),
    };
    description.extend(pages.map(|pages| format!("More is said in {pages}.")));
    let mut sections = options(path, command);
    sections.extend(beneath(command));
    Document {
        usage: usage(path, command),
        summary: command.summary,
        description,
        sections,
        address: command.address,
    }
}

/// The usage line without `Usage: `.
fn usage(path: &[&Command], command: &Command) -> String {
    let names: Vec<&str> = path.iter().map(|command| command.name).collect();
    let mut text = format!("{} [OPTION]...", names.join(" "));
    if command.commands.is_empty() {
        for operand in command.operands {
            let _infallible = write!(
                text,
                " {}",
                operand_form(operand.argument.name, operand.arity)
            );
        }
    } else if command.alone {
        text.push_str(" [COMMAND [ARGUMENT]...]");
    } else {
        text.push_str(" COMMAND [ARGUMENT]...");
    }
    text
}

/// An operand as the usage line takes it: `NAME`, `[NAME]`, `[NAME]...`,
/// `NAME...`.
#[must_use]
pub(crate) fn operand_form(name: &str, arity: Arity) -> String {
    match arity {
        Arity::One => name.to_owned(),
        Arity::Optional => format!("[{name}]"),
        Arity::Any => format!("[{name}]..."),
        Arity::Some => format!("{name}..."),
    }
}

/// The option sections: the command's own with `--help` and, at the root,
/// `--version`; the global options of the commands above; the development
/// options of both.
fn options(path: &[&Command], command: &Command) -> Vec<Section> {
    let globals: Vec<&Flag> = path[..path.len().saturating_sub(1)]
        .iter()
        .flat_map(|above| above.flags.iter().copied())
        .filter(|flag| flag.scope == Scope::Global)
        .collect();
    let own: Vec<&Flag> = command
        .flags
        .iter()
        .copied()
        .filter(|flag| flag.heading == Heading::Options)
        .chain(std::iter::once(&HELP))
        .chain((path.len() <= 1).then_some(&VERSION))
        .collect();
    let mandatory = command.flags.iter().chain(&globals).any(|flag| {
        flag.short.is_some() && flag.long.is_some() && matches!(flag.value, Value::Required(_))
    });
    let mut sections = vec![Section {
        part: Part::Options { mandatory },
        rows: own.iter().map(|flag| declared(flag, command)).collect(),
    }];
    let shown: Vec<Row> = globals
        .iter()
        .filter(|flag| flag.heading == Heading::Options)
        .map(|flag| Row {
            term: column(flag),
            text: vec![tiered(flag.help.to_owned(), flag, command)],
        })
        .collect();
    if !shown.is_empty() {
        sections.push(Section {
            part: Part::Globals,
            rows: shown,
        });
    }
    let development: Vec<Row> = command
        .flags
        .iter()
        .chain(&globals)
        .filter(|flag| flag.heading == Heading::Development)
        .map(|flag| declared(flag, command))
        .collect();
    if !development.is_empty() {
        sections.push(Section {
            part: Part::Development,
            rows: development,
        });
    }
    sections
}

/// A flag's row on a page that shows it whole: its help, its choices, its
/// default and its variable, then its description.
fn declared(flag: &Flag, command: &Command) -> Row {
    let mut text = vec![tiered(flag_help(flag), flag, command)];
    text.extend(paragraphs(flag.description));
    Row {
        term: column(flag),
        text,
    }
}

/// `said`, and where `command` reads the name of what it destroys by
/// `flag`, what that name is (CLI-056's T2): only on that command's page.
fn tiered(mut said: String, flag: &Flag, command: &Command) -> String {
    if let Some(Tier::Named { by, kind }) = command.tier
        && std::ptr::eq(by, flag)
    {
        let what = match kind {
            Kind::Name(what) => what.to_owned(),
            other => other.placeholder().to_ascii_lowercase(),
        };
        let given = match (flag.long, flag.argument()) {
            (Some(long), Some(argument)) => format!("--{long}={}", argument.name),
            _ => flag.spelled(),
        };
        if !said.is_empty() {
            said.push_str("; ");
        }
        let _infallible = write!(
            said,
            "what this command destroys is confirmed by the {what}'s name, typed when asked, \
             or given as {given}"
        );
    }
    said
}

/// What follows the options: the operands, the commands shown, the exit
/// statuses and the examples.
fn beneath(command: &Command) -> Vec<Section> {
    let mut sections = Vec::new();
    if command.commands.is_empty()
        && command.operands.iter().any(|operand| {
            !operand.help.is_empty() || matches!(operand.argument.kind, Kind::Choice(_))
        })
    {
        sections.push(Section {
            part: Part::Operands,
            rows: command
                .operands
                .iter()
                .map(|operand| Row {
                    term: operand_form(operand.argument.name, operand.arity),
                    text: vec![argument_help(operand.help, Some(&operand.argument))],
                })
                .collect(),
        });
    }
    let mut group: Option<Option<&Group>> = None;
    for shown in command.commands.iter().filter(|beneath| beneath.shown) {
        let row = Row {
            term: shown.name.to_owned(),
            text: vec![shown.summary.to_owned()],
        };
        let same = group.is_some_and(|open: Option<&Group>| match (open, shown.group) {
            (Some(open), Some(this)) => std::ptr::eq(open, this),
            (None, None) => true,
            _ => false,
        });
        match sections.last_mut() {
            Some(section) if same => section.rows.push(row),
            _ => {
                group = Some(shown.group);
                sections.push(Section {
                    part: Part::Commands(shown.group.map(|group| group.name)),
                    rows: vec![row],
                });
            }
        }
    }
    if !command.exits.is_empty() {
        sections.push(Section {
            part: Part::Exits,
            rows: command
                .exits
                .iter()
                .map(|exit| Row {
                    term: exit.status.to_string(),
                    text: vec![exit.meaning.to_owned()],
                })
                .collect(),
        });
    }
    if !command.examples.is_empty() {
        sections.push(Section {
            part: Part::Examples,
            rows: command
                .examples
                .iter()
                .map(|example| Row {
                    term: example.line.to_owned(),
                    text: vec![example.says.to_owned()],
                })
                .collect(),
        });
    }
    sections
}

/// What the help says of a flag: its help, its default and its variable.
fn flag_help(flag: &Flag) -> String {
    let mut said = argument_help(flag.help, flag.argument());
    if let Some(default) = flag.default {
        let _infallible = write!(said, " (default: {default})");
    }
    if let Some(variable) = flag.variable {
        let _infallible = write!(said, " [environment: {variable}]");
    }
    said
}

/// `help`, and the values of `argument` where it is a choice, as
/// coreutils says them: "WHEN is 'always', 'auto', or 'never'", a value's
/// other words after it.
fn argument_help(help: &str, argument: Option<&Argument>) -> String {
    let mut said = help.to_owned();
    let Some(argument) = argument else {
        return said;
    };
    let Kind::Choice(groups) = argument.kind else {
        return said;
    };
    let values: Vec<String> = groups
        .iter()
        .filter_map(|group| {
            let (first, others) = group.split_first()?;
            let others: Vec<String> = others.iter().map(|word| format!("'{word}'")).collect();
            Some(if others.is_empty() {
                format!("'{first}'")
            } else {
                format!("'{first}' (also {})", others.join(", "))
            })
        })
        .collect();
    let listed = match values.as_slice() {
        [] => return said,
        [one] => one.clone(),
        [one, other] => format!("{one} or {other}"),
        [rest @ .., last] => format!("{}, or {last}", rest.join(", ")),
    };
    if !said.is_empty() {
        said.push_str("; ");
    }
    let _infallible = write!(said, "{} is {listed}", argument.name);
    said
}

/// A flag's left column: `  -o, --output=FILE`, `      --yes[=NAME]`,
/// `  -c[ARG]`.
fn column(flag: &Flag) -> String {
    let mut left = match flag.short {
        Some(letter) if flag.long.is_some() => format!("  -{}, ", char::from(letter)),
        Some(letter) => format!("  -{}", char::from(letter)),
        None => "      ".to_owned(),
    };
    if let Some(long) = flag.long {
        left.push_str("--");
        left.push_str(long);
    }
    let _infallible = match (&flag.value, flag.long.is_some()) {
        (Value::Absent, _) => Ok(()),
        (Value::Required(argument), true) => write!(left, "={}", argument.name),
        (Value::Required(argument), false) => write!(left, " {}", argument.name),
        (Value::Optional(argument), true) => write!(left, "[={}]", argument.name),
        (Value::Optional(argument), false) => write!(left, "[{}]", argument.name),
    };
    left
}

/// Whether `flag`'s one line of help is one line on the terminal under
/// its column -- beside its left column, or beneath one too wide: what a
/// global flag's help must be, since every command beneath lists it so.
#[must_use]
pub(crate) fn one_line(flag: &Flag) -> bool {
    width(flag.help) <= WIDTH - COLUMN
}

/// A text's paragraphs, each one line: the paragraphs a blank line parts,
/// the line feeds and runs of spaces within one read as one space.
fn paragraphs(text: &str) -> Vec<String> {
    text.split("\n\n")
        .map(|paragraph| paragraph.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|paragraph| !paragraph.is_empty())
        .collect()
}

/// The document as the terminal shows it, in GNU's layout, every line
/// within 79 columns where its words allow: a usage too long for one line
/// goes on beneath `Usage: `'s end, a long summary beneath its start.
#[must_use]
pub fn terminal(document: &Document) -> String {
    let mut text = String::new();
    lines(&mut text, &format!("Usage: {}", document.usage), 0, 7);
    if document.summary.trim().is_empty() {
        text.push('\n');
    } else {
        lines(&mut text, document.summary, 0, 0);
    }
    for paragraph in &document.description {
        text.push('\n');
        lines(&mut text, paragraph, 0, 0);
    }
    for section in &document.sections {
        text.push('\n');
        match section.part {
            Part::Options { mandatory } => {
                if mandatory {
                    text.push_str(MANDATORY);
                    text.push('\n');
                }
            }
            ref part => {
                text.push_str(part.heading());
                text.push_str(":\n");
            }
        }
        for row in &section.rows {
            match section.part {
                Part::Options { .. } | Part::Globals | Part::Development => {
                    written(&mut text, &row.term, &row.text, COLUMN);
                }
                Part::Operands | Part::Commands(_) => {
                    written(&mut text, &format!("  {}", row.term), &row.text, COLUMN);
                }
                Part::Exits => {
                    let widest = section
                        .rows
                        .iter()
                        .map(|row| row.term.len())
                        .max()
                        .unwrap_or(1);
                    let left = format!(" {:>widest$}", row.term);
                    written(&mut text, &left, &row.text, widest + 3);
                }
                Part::Examples => {
                    example(&mut text, &row.term);
                    for paragraph in &row.text {
                        text.push_str(&" ".repeat(SAYS));
                        lines(&mut text, paragraph, SAYS, SAYS);
                    }
                }
            }
        }
    }
    if let Some(address) = document.address {
        let _infallible = write!(text, "\n{address}\n");
    }
    text
}

/// An example's command line as the terminal shows it, after `  $ `: where
/// it would pass [`WIDTH`], broken between words outside quotes, each line
/// but the last ended by ` \` as a shell continues one, the next indented
/// beneath the command -- a line a person copies and runs as it stands.
fn example(text: &mut String, line: &str) {
    let mut words: Vec<String> = vec![String::new()];
    let mut quote: Option<char> = None;
    for character in line.chars() {
        match (quote, character) {
            (None, ' ') => words.push(String::new()),
            (None, '\'' | '"') => quote = Some(character),
            (Some(open), _) if open == character => quote = None,
            _ => {}
        }
        if (quote.is_some() || character != ' ')
            && let Some(word) = words.last_mut()
        {
            word.push(character);
        }
    }
    let mut current = String::from("  $");
    for word in words.iter().filter(|word| !word.is_empty()) {
        let fresh = current.trim_start() == "$" || current.trim().is_empty();
        if !fresh && width(&current) + 1 + width(word) + 2 > WIDTH {
            text.push_str(&current);
            text.push_str(" \\\n");
            current = " ".repeat(SAYS - 1);
        }
        current.push(' ');
        current.push_str(word);
    }
    text.push_str(&current);
    text.push('\n');
}

/// One row: the left column, then the text from `at` on, wrapped by the
/// one wrap under its column; a left column too wide for it puts the text
/// on the next line. Each further paragraph stands beneath, under the same
/// column, after an empty line.
fn written(text: &mut String, left: &str, said: &[String], at: usize) {
    text.push_str(left);
    let mut paragraphs = said.iter().filter(|paragraph| !paragraph.trim().is_empty());
    let Some(first) = paragraphs.next() else {
        text.push('\n');
        return;
    };
    let used = width(left);
    if used + 2 > at {
        text.push('\n');
        text.push_str(&" ".repeat(at));
    } else {
        text.push_str(&" ".repeat(at - used));
    }
    lines(text, first, at, at);
    for paragraph in paragraphs {
        text.push('\n');
        text.push_str(&" ".repeat(at));
        lines(text, paragraph, at, at);
    }
}

/// `paragraph` wrapped to [`WIDTH`] by the one wrap, its first line after
/// `first` columns the caller wrote, every later one indented by `indent`,
/// each ending in a newline.
fn lines(text: &mut String, paragraph: &str, first: usize, indent: usize) {
    for line in wrap(
        paragraph,
        WIDTH,
        Margins {
            first,
            indent,
            hang: 0,
        },
    ) {
        text.push_str(line.trim_end());
        text.push('\n');
    }
}

/// The document as the manual writes it, in Markdown, in the terminal's
/// order: the usage as a block of code, the summary, the description, then
/// each section under its heading, a row a term and its definition.
#[must_use]
pub fn manual(document: &Document) -> String {
    let mut text = format!(
        "```text\nUsage: {}\n```\n\n{}\n",
        document.usage,
        marked(document.summary)
    );
    for paragraph in &document.description {
        let _infallible = write!(text, "\n{}\n", marked(paragraph));
    }
    for section in &document.sections {
        let _infallible = write!(text, "\n## {}\n", section.part.heading());
        if matches!(section.part, Part::Options { mandatory: true }) {
            let _infallible = write!(text, "\n{MANDATORY}\n");
        }
        for row in &section.rows {
            if section.part == Part::Examples {
                let _infallible = write!(text, "\n```text\n$ {}\n```\n", row.term);
                for paragraph in &row.text {
                    let _infallible = write!(text, "\n{}\n", marked(paragraph));
                }
            } else {
                let _infallible = write!(text, "\n`{}`\n", row.term.trim());
                for (index, paragraph) in row.text.iter().enumerate() {
                    if index > 0 {
                        text.push('\n');
                    }
                    let _infallible = writeln!(text, ": {}", marked(paragraph));
                }
            }
        }
    }
    if let Some(address) = document.address {
        let _infallible = write!(text, "\n<{address}>\n");
    }
    text
}

/// Where the terminal's rendering of `document` and the manual's part: the
/// first of the document's texts -- its usage, summary and description,
/// each section's heading but the options', each row's term and text, its
/// address -- that one of them does not carry after the text before it,
/// white space read as one space, Markdown's escapes and a shell's
/// continuation of an example read back; none where both carry every text
/// in its order (clarity round 17, A17-7: one document, two thin
/// renderers, the same sections in the same order with the same text).
pub(crate) fn disagreement(document: &Document) -> Option<String> {
    let mut expected: Vec<String> = vec![document.usage.clone(), document.summary.to_owned()];
    expected.extend(document.description.iter().cloned());
    for section in &document.sections {
        if !matches!(section.part, Part::Options { .. }) {
            expected.push(section.part.heading().to_owned());
        }
        for row in &section.rows {
            expected.push(row.term.trim().to_owned());
            expected.extend(row.text.iter().cloned());
        }
    }
    expected.extend(document.address.map(str::to_owned));
    let renderings = [
        ("terminal", flat(&terminal(document).replace(" \\\n", " "))),
        ("manual", flat(&unmarked(&manual(document)))),
    ];
    for (name, rendering) in renderings {
        let mut from = 0;
        for text in &expected {
            let text = flat(text);
            match rendering.get(from..).and_then(|rest| rest.find(&text)) {
                Some(found) => from += found + text.len(),
                None => return Some(format!("the {name}'s rendering lacks {text:?}")),
            }
        }
    }
    None
}

/// `text` with every run of white space one space.
fn flat(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `text` as it reads once Markdown's escapes [`marked`] wrote are read
/// back: outside a code span, a backslash before a punctuation mark; and
/// the three entities.
fn unmarked(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut characters = text.chars().peekable();
    let mut in_code = false;
    while let Some(character) = characters.next() {
        match character {
            '`' => {
                in_code = !in_code;
                out.push(character);
            }
            '\\' if !in_code => match characters.peek() {
                Some(&next) if next.is_ascii_punctuation() => {
                    out.push(next);
                    characters.next();
                }
                _ => out.push(character),
            },
            other => out.push(other),
        }
    }
    out.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// `text` made safe for Markdown: outside its code spans, the characters
/// Markdown would read as markup -- a placeholder `<entry>` as a tag, an
/// ampersand as an entity, an asterisk or an underscore as emphasis,
/// brackets as a link, a backtick no other closes as a code span's start
/// -- and, at a line's start, what would begin a heading, a list or a
/// quotation (`#`, `-`, `+`, `>`, `=`, `1.`), written as the characters
/// they are; and what the manual's smart punctuation would turn into
/// other characters -- two hyphens into a dash, three points into an
/// ellipsis, a straight quotation mark into a curly one (manual/book.toml)
/// -- escaped, so that `--machine` stays what a person types
/// (codequality-r30 finding 4).
fn marked(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_code = false;
    let mut line_start = true;
    let mut digits = false;
    for (at, character) in text.char_indices() {
        let starting = line_start;
        line_start = character == '\n' || (line_start && character == ' ');
        match character {
            '`' if in_code || text.get(at + 1..).is_some_and(|rest| rest.contains('`')) => {
                in_code = !in_code;
                out.push('`');
            }
            '<' if !in_code => out.push_str("&lt;"),
            '>' if !in_code && !starting => out.push_str("&gt;"),
            '&' if !in_code => out.push_str("&amp;"),
            '*' | '_' | '[' | ']' | '\\' | '`' | '\'' | '"' if !in_code => {
                out.push('\\');
                out.push(character);
            }
            '#' | '-' | '+' | '>' | '=' if !in_code && starting => {
                out.push('\\');
                out.push(character);
            }
            '.' | ')' if !in_code && digits => {
                out.push('\\');
                out.push(character);
            }
            '-' if !in_code && run(text, at, '-') >= 2 => {
                out.push('\\');
                out.push(character);
            }
            '.' if !in_code && run(text, at, '.') >= 3 => {
                out.push('\\');
                out.push(character);
            }
            other => out.push(other),
        }
        digits = !in_code && character.is_ascii_digit() && (starting || digits);
    }
    out
}

/// How long the run of `character` is that the one at `at` of `text` is
/// part of.
fn run(text: &str, at: usize, character: char) -> usize {
    let before = text.get(..at).map_or(0, |head| {
        head.chars().rev().take_while(|&c| c == character).count()
    });
    let after = text.get(at..).map_or(0, |tail| {
        tail.chars().take_while(|&c| c == character).count()
    });
    before + after
}

#[cfg(test)]
mod tests {
    use atomos_error::Page;

    use crate::grammar::{
        Argument, Arity, Command, Example, Exit, Flag, Group, Kind, Operand, Program, Tier,
    };
    use crate::help::{
        argument_help, disagreement, document, help, manual, marked, terminal, tiered, unmarked,
    };

    static VERBOSE: Flag = Flag::long("verbose", "say everything, between the steps")
        .short(b'v')
        .global()
        .described("Every step says what it did, the moment it ends.");
    static YES: Flag = Flag::long("yes", "nobody is there: every question answered")
        .may_take(Argument::of(Kind::Name("device")))
        .global()
        .whole();
    static SETTINGS: Flag = Flag::long(
        "settings",
        "the machine's settings file, written by the installer before",
    )
    .short(b's')
    .takes(Argument::of(Kind::File));
    static FORMAT: Flag = Flag::long("format", "how the answer is written")
        .takes(Argument::new(
            "FORMAT",
            Kind::Choice(&[&["text"], &["json"]]),
        ))
        .default("text")
        .variable("ATOMOS_FORMAT");
    static PROGRAMS: Flag = Flag::long(
        "programs-of-the-image-built-beside-this-one",
        "where the image's programs are, as the build laid them out for a test of this tree",
    )
    .takes(Argument::of(Kind::Directory))
    .development();
    static LEVEL: Flag = Flag::letter(b'c', "a letter with an argument in its word")
        .may_take(Argument::of(Kind::Count));
    static TABLE: Flag =
        Flag::letter(b't', "a letter with an argument").takes(Argument::of(Kind::Text));

    static OK: Exit = Exit {
        status: 0,
        meaning: "if the machine is installed",
    };
    static FAILED: Exit = Exit {
        status: 1,
        meaning: "if atomos could not do what was asked",
    };
    static USAGE: Exit = Exit {
        status: 2,
        meaning: "if the command line is wrong",
    };
    static JUMPED: Exit = Exit {
        status: 6,
        meaning: "jumped: the time is trusted, but the clock jumped ahead in this boot; nothing is \
                  to be destroyed by it until the next",
    };

    static INSTALL: Command = Command {
        description: "Writes the image onto the disks the settings name, after it has checked them all, and asks before it writes over anything.\n\nA second paragraph.",
        flags: &[&SETTINGS, &FORMAT, &PROGRAMS, &LEVEL, &TABLE],
        operands: &[
            Operand::new(
                Argument::new("CONFIG", Kind::Path),
                Arity::Optional,
                "the project",
            ),
            Operand::new(
                Argument::new("MACHINE", Kind::Name("machine")),
                Arity::One,
                "the machine to install",
            ),
            Operand::new(Argument::new("DISK", Kind::Path), Arity::Any, ""),
        ],
        examples: &[Example {
            line: "atomos install --settings router.yaml router",
            says: "Install the machine router with the settings the installer wrote",
        }],
        exits: &[&OK, &FAILED, &USAGE],
        tier: Some(Tier::Named {
            by: &YES,
            kind: Kind::Name("machine"),
        }),
        see: &[
            Page::new("concepts/installing.md", "Installing a machine"),
            Page::new("reference/disks.md", "Disks"),
        ],
        address: Some("https://atomos.example/reference/commands/atomos-install.html"),
        ..Command::named("install", "Install a machine onto its disks")
    };
    static HIDDEN: Command = Command {
        shown: false,
        operands: &[Operand::new(
            Argument::new("WORD", Kind::Text),
            Arity::Some,
            "",
        )],
        ..Command::named("__complete", "Answer a shell's completion")
    };
    static ROOT: Command = Command {
        flags: &[&VERBOSE, &YES],
        commands: &[&INSTALL, &HIDDEN],
        exits: &[&OK, &USAGE],
        ..Command::named("atomos", "Build, test and install machines")
    };
    static PROGRAM: Program = Program {
        root: &ROOT,
        usage: 2,
        exits: &[&OK, &FAILED, &USAGE, &JUMPED],
    };

    /// Verifies: REQ-ARG-9. Technique: syntax (every part of the layout
    /// once: the globals of the level above one short line each, a T2
    /// tier's sentence, the pages sent to, the address last). Oracle:
    /// approved (the GNU Coding Standards' layout, as coreutils writes it;
    /// clarity round 6, H4 and H5; clarity round 41, A41-1).
    #[test]
    fn the_help_of_a_command_is_written_in_gnu_s_layout_with_its_exits_and_examples() {
        assert_eq!(
            help(&PROGRAM, &[&ROOT, &INSTALL]),
            "\
Usage: atomos install [OPTION]... [CONFIG] MACHINE [DISK]...
Install a machine onto its disks

Writes the image onto the disks the settings name, after it has checked them
all, and asks before it writes over anything.

A second paragraph.

More is said in the manual's pages 'Installing a machine' and 'Disks'.

Mandatory arguments to long options are mandatory for short options too.
  -s, --settings=FILE         the machine's settings file, written by the
                              installer before
      --format=FORMAT         how the answer is written; FORMAT is 'text' or
                              'json' (default: text) [environment:
                              ATOMOS_FORMAT]
  -c[COUNT]                   a letter with an argument in its word
  -t TEXT                     a letter with an argument
      --help                  display this help and exit

Global options:
  -v, --verbose               say everything, between the steps
      --yes[=NAME]            nobody is there: every question answered; what
                              this command destroys is confirmed by the
                              machine's name, typed when asked, or given as
                              --yes=NAME

Development options:
      --programs-of-the-image-built-beside-this-one=DIRECTORY
                              where the image's programs are, as the build laid
                              them out for a test of this tree

Operands:
  [CONFIG]                    the project
  MACHINE                     the machine to install
  [DISK]...

Exit status:
 0  if the machine is installed
 1  if atomos could not do what was asked
 2  if the command line is wrong

Examples:
  $ atomos install --settings router.yaml router
      Install the machine router with the settings the installer wrote

https://atomos.example/reference/commands/atomos-install.html
"
        );
    }

    /// Verifies: REQ-ARG-9. Technique: partition (no argument, an argument
    /// of another kind, a choice of no word, of one, two and three values,
    /// a value with other words, no help of its own). Oracle: approved (as
    /// coreutils says a choice's values: "WHEN is 'always', 'auto', or
    /// 'never'").
    #[test]
    fn a_choice_s_values_are_said_in_its_help() {
        let choice = |groups| Argument::new("WHEN", Kind::Choice(groups));
        assert_eq!(argument_help("colourise", None), "colourise");
        assert_eq!(
            argument_help("colourise", Some(&Argument::of(Kind::File))),
            "colourise"
        );
        assert_eq!(
            argument_help("colourise", Some(&choice(&[&[]]))),
            "colourise"
        );
        assert_eq!(
            argument_help("colourise", Some(&choice(&[&["always"]]))),
            "colourise; WHEN is 'always'"
        );
        assert_eq!(
            argument_help("", Some(&choice(&[&["text"], &["json", "javascript"]]))),
            "WHEN is 'text' or 'json' (also 'javascript')"
        );
        assert_eq!(
            argument_help(
                "colourise",
                Some(&choice(&[
                    &["always", "yes", "force"],
                    &["auto"],
                    &["never"]
                ]))
            ),
            "colourise; WHEN is 'always' (also 'yes', 'force'), 'auto', or 'never'"
        );
    }

    /// Verifies: REQ-ARG-9, REQ-ARG-3. Technique: partition (a level with
    /// commands that runs alone, beside one that does not). Oracle:
    /// specification (a command named beneath it is optional, as `git
    /// stash`'s usage writes it).
    #[test]
    fn the_usage_of_a_level_that_runs_alone_names_its_command_as_optional() {
        static ALONE: Command = Command {
            commands: &[&INSTALL],
            alone: true,
            ..Command::named("stash", "Put it away, or another verb")
        };
        static AT_TOP: Command = Command {
            commands: &[&ALONE],
            ..Command::named("git", "A program")
        };
        static GIT: Program = Program {
            root: &AT_TOP,
            usage: 2,
            exits: &[],
        };
        let said = help(&GIT, &[&AT_TOP, &ALONE]);
        assert_eq!(
            said.lines().next(),
            Some("Usage: git stash [OPTION]... [COMMAND [ARGUMENT]...]")
        );
        assert_eq!(
            help(&GIT, &[&AT_TOP]).lines().next(),
            Some("Usage: git [OPTION]... COMMAND [ARGUMENT]...")
        );
    }

    /// Verifies: REQ-ARG-9. Technique: partition (the root, a level with
    /// commands, a hidden command, a global flag with its whole text on the
    /// page that declares it). Oracle: approved (clarity round 6, H5: the
    /// whole text on the top page alone).
    #[test]
    fn the_help_of_the_root_lists_its_shown_commands_and_the_version() {
        assert_eq!(
            help(&PROGRAM, &[&ROOT]),
            "\
Usage: atomos [OPTION]... COMMAND [ARGUMENT]...
Build, test and install machines

  -v, --verbose               say everything, between the steps

                              Every step says what it did, the moment it ends.
      --yes[=NAME]            nobody is there: every question answered
      --help                  display this help and exit
      --version               output version information and exit

Commands:
  install                     Install a machine onto its disks

Exit status:
 0  if the machine is installed
 2  if the command line is wrong
"
        );
        assert_eq!(
            help(&PROGRAM, &[]),
            help(&PROGRAM, &[&ROOT]),
            "an empty path is the root's"
        );
    }

    /// Verifies: REQ-ARG-9. Technique: partition (two groups of commands,
    /// a hidden command among them). Oracle: specification (the top-level
    /// list in groups named for the job, in the order their first command
    /// is declared; clarity round 6, H2).
    #[test]
    fn a_level_with_groups_lists_its_commands_under_their_headings_in_order() {
        static START: Group = Group::new("Start");
        static BUILD: Group = Group::new("Build and test");
        static INIT: Command = Command {
            group: Some(&START),
            ..Command::named(
                "init",
                "Make a project, its keys and its first administrator",
            )
        };
        static VALIDATE: Command = Command {
            group: Some(&START),
            ..Command::named("validate", "Check a project without building anything")
        };
        static BUILT: Command = Command {
            group: Some(&BUILD),
            ..Command::named("build", "Build machines' images")
        };
        static SECRET: Command = Command {
            shown: false,
            ..Command::named("__sandbox", "Not for people")
        };
        static GROUPED: Command = Command {
            commands: &[&INIT, &SECRET, &VALIDATE, &BUILT],
            ..Command::named("atomos", "Build machines")
        };
        static GROUPING: Program = Program {
            root: &GROUPED,
            usage: 2,
            exits: &[],
        };
        let said = help(&GROUPING, &[&GROUPED]);
        let listed = &said[said.find("\nStart:").unwrap_or(0)..];
        assert_eq!(
            listed,
            "\nStart:
  init                        Make a project, its keys and its first
                              administrator
  validate                    Check a project without building anything

Build and test:
  build                       Build machines' images
"
        );
        assert!(!said.contains("Commands:"), "{said}");
    }

    /// Verifies: REQ-ARG-9. Technique: boundary (an exit's meaning that
    /// fits, and one past the width). Oracle: specification (every row of
    /// the document wrapped under its own column; clarity round 83, A83-6
    /// item 2).
    #[test]
    fn an_exit_row_is_wrapped_under_its_column() {
        static CLOCKED: Command = Command {
            exits: &[&OK, &JUMPED],
            ..Command::named("wait", "Wait for the clock")
        };
        let said = terminal(&document(&PROGRAM, &[&ROOT, &CLOCKED]));
        let exits = &said[said.find("Exit status:").unwrap_or(0)..];
        assert_eq!(
            exits,
            "Exit status:
 0  if the machine is installed
 6  jumped: the time is trusted, but the clock jumped ahead in this boot;
    nothing is to be destroyed by it until the next
"
        );
    }

    /// Verifies: REQ-ARG-9. Technique: syntax (each markup Markdown reads
    /// in a line and at a line's start, a code span closed and one left
    /// open). Oracle: specification (CommonMark: a backslash before ASCII
    /// punctuation writes it as itself; `&lt;` and `&amp;` are entities).
    #[test]
    fn markdown_s_markup_in_a_help_text_is_written_as_itself() {
        for (text, written) in [
            ("a <b> & c", "a &lt;b&gt; &amp; c"),
            ("`<b>` and <b>", "`<b>` and &lt;b&gt;"),
            ("an open `code and <b>", "an open \\`code and &lt;b&gt;"),
            ("*a* _b_ [c] \\d", "\\*a\\* \\_b\\_ \\[c\\] \\\\d"),
            ("# a heading", "\\# a heading"),
            ("- a\n  + b\n> c\n= d", "\\- a\n  \\+ b\n\\> c\n\\= d"),
            ("1. first\n10) tenth", "1\\. first\n10\\) tenth"),
            ("a-b, 1.5 and x > 1", "a-b, 1.5 and x &gt; 1"),
        ] {
            assert_eq!(marked(text), written, "{text:?}");
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-ARG-9. Technique: property (any text of the
        /// characters Markdown reads as markup, at a line's start and
        /// within, code spans closed and left open). Oracle: round trip
        /// (what `marked` escapes, `unmarked` reads back as it was: the
        /// manual's rendering carries the help's text itself).
        #[test]
        fn a_text_marked_for_markdown_reads_back_as_itself(
            text in "[a1 <>*_\\[\\]\\\\`#+=.)'\"\n-]{0,24}",
        ) {
            proptest::prop_assert_eq!(unmarked(&marked(&text)), text);
        }

        /// Verifies: REQ-ARG-9. Technique: property (a word of the
        /// characters Markdown reads as markup and of those the manual's
        /// smart punctuation turns into others: hyphens, points, quotation
        /// marks). Oracle: reference (pulldown-cmark with the extensions
        /// mdBook renders the manual with, its smart punctuation among them:
        /// the page shows the help's text itself, `--machine` as a person
        /// types it -- codequality-r30 finding 4).
        #[test]
        fn a_word_marked_for_markdown_is_shown_by_the_manual_as_itself(
            text in "[a1<>*_\\[\\]\\\\`#+=.)'\"&-]{1,24}",
        ) {
            proptest::prop_assert_eq!(as_the_manual_shows(&marked(&text)), text);
        }
    }

    /// The text a page's Markdown shows once mdBook has read it: the
    /// extensions mdBook 0.5 turns on and the manual's smart punctuation
    /// (manual/book.toml), its code spans written back between backticks.
    fn as_the_manual_shows(markdown: &str) -> String {
        use pulldown_cmark::{Event, Options, Parser};
        let options = Options::ENABLE_TABLES
            | Options::ENABLE_FOOTNOTES
            | Options::ENABLE_STRIKETHROUGH
            | Options::ENABLE_TASKLISTS
            | Options::ENABLE_HEADING_ATTRIBUTES
            | Options::ENABLE_SMART_PUNCTUATION
            | Options::ENABLE_DEFINITION_LIST
            | Options::ENABLE_GFM;
        let mut shown = String::new();
        for event in Parser::new_ext(markdown, options) {
            match event {
                Event::Text(text) => shown.push_str(&text),
                Event::Code(code) => {
                    shown.push('`');
                    shown.push_str(&code);
                    shown.push('`');
                }
                Event::SoftBreak | Event::HardBreak => shown.push('\n'),
                _ => {}
            }
        }
        shown
    }

    /// Verifies: REQ-ARG-9. Technique: partition (two and three hyphens,
    /// three points, both quotation marks, each outside code and within
    /// it). Oracle: reference (pulldown-cmark with the manual's smart
    /// punctuation: approve's page once showed "named with \u{2013}machine",
    /// codequality-r30 finding 4).
    #[test]
    fn the_manual_s_smart_punctuation_leaves_a_help_s_text_as_it_is() {
        for text in [
            "named with --machine",
            "a flag --- or three",
            "and so on...",
            "the 'quoted' word and the \"other\"",
            "`--machine` and `a...b`",
        ] {
            assert_eq!(as_the_manual_shows(&marked(text)), text);
        }
        assert_eq!(marked("--settings"), "\\-\\-settings");
        assert_eq!(marked("a-b"), "a-b", "a hyphen alone is none of its");
    }

    /// Verifies: REQ-ARG-9. Technique: partition (a name's kind, said by
    /// its word, and another kind, said by its own name). Oracle:
    /// specification (CLI-056's T2: the sentence says what is named).
    #[test]
    fn a_tier_s_name_is_said_by_its_word_else_by_its_kind() {
        static FORGET: Command = Command {
            tier: Some(Tier::Named {
                by: &YES,
                kind: Kind::Host,
            }),
            ..Command::named("forget", "Forget a host")
        };
        assert_eq!(
            tiered(String::new(), &YES, &FORGET),
            "what this command destroys is confirmed by the host's name, typed when asked, or \
             given as --yes=NAME"
        );
    }

    /// Verifies: REQ-ARG-9. Technique: partition (an ampersand and the
    /// entities Markdown reads, outside code) and scenario (an example
    /// longer than a line, continued as a shell continues one). Oracle:
    /// specification (both renderings carry each text of the document).
    #[test]
    fn both_renderings_carry_an_entity_and_a_continued_example() {
        static LONG: Command = Command {
            examples: &[Example {
                line: "atomos install --settings /a/very/long/path/to/the/settings.yaml \
                       --format json 'a quoted word that stays whole' router",
                says: "installs the router",
            }],
            exits: &[&OK],
            ..Command::named("install", "Install a machine")
        };
        assert_eq!(unmarked(&marked("a &lt; & <b>")), "a &lt; & <b>");
        assert_eq!(
            unmarked(r"C:\path and a last \"),
            r"C:\path and a last \",
            "a backslash before no punctuation mark is no escape"
        );
        let written = document(&PROGRAM, &[&ROOT, &LONG]);
        let shown = terminal(&written);
        assert!(
            shown.contains(
                "  $ atomos install --settings /a/very/long/path/to/the/settings.yaml --format \\\n      \
                 json 'a quoted word that stays whole' router\n"
            ),
            "{shown}"
        );
        assert!(shown.lines().all(|line| line.len() <= 80), "{shown}");
        assert_eq!(disagreement(&written), None);
    }

    /// Verifies: REQ-ARG-9. Technique: syntax (every part once). Oracle:
    /// approved (the manual's command reference: the summary, the usage as
    /// code, each section under its heading, a row a term and its
    /// definition, Markdown's markup escaped outside code).
    #[test]
    fn the_manual_writes_the_same_document_in_markdown() {
        static ESCAPED: Flag = Flag::long("entry", "the <entry> of the `vault:<entry>` form")
            .takes(Argument::of(Kind::Text));
        static MARKED: Command = Command {
            flags: &[&ESCAPED],
            exits: &[&OK],
            examples: &[Example {
                line: "atomos vault set --entry a",
                says: "Set *a*",
            }],
            address: Some("https://atomos.example/a.html"),
            ..Command::named("set", "Put a secret in")
        };
        assert_eq!(
            manual(&document(&PROGRAM, &[&ROOT, &MARKED])),
            "\
```text
Usage: atomos set [OPTION]...
```

Put a secret in

## Options

`--entry=TEXT`
: the &lt;entry&gt; of the `vault:<entry>` form

`--help`
: display this help and exit

## Global options

`-v, --verbose`
: say everything, between the steps

`--yes[=NAME]`
: nobody is there: every question answered

## Exit status

`0`
: if the machine is installed

## Examples

```text
$ atomos vault set --entry a
```

Set \\*a\\*

<https://atomos.example/a.html>
"
        );
    }
}
