// SPDX-License-Identifier: Apache-2.0

//! C-SPELLINGS-1 (CONTRIBUTING §7a rule 19, decision 0412 point 10): an
//! external interface is spelled only by its owner.
//!
//! An interface atomos speaks but does not define -- a path the kernel
//! names, a program a package installs, a method of a service, a key of
//! GNOME's schemas, a line of a file systemd reads -- is spelled by one
//! crate, its owner, which every other place goes through: one typed
//! function or constant, so that the interface is met one way and moves in
//! one place. Where Rust resolves the thing -- a method's path, a type --
//! the owner table, `ci/owners.tsv`, refuses it to every place but its
//! owner at compile time (§7a rule 17), and no rule reads text. What no
//! type reaches is the remainder: a string a program opens, starts or
//! writes, and the data a crate ships -- a unit's file, a schema, a
//! script. That is this rule's, and only that.
//!
//! The tables state it, each row an interface, its owner and its spellings,
//! the industry's ownership table (Chromium's `DEPS` `include_rules`,
//! Android's `visibility`) rather than a list of past slips:
//!
//! - `ci/technologies.tsv`, a technology's row: its `owner`, its `spellings:`, the
//!   files `beside:` the owner that write them too, the owner's item every
//!   other place goes `through:`, and why no construction reaches them,
//!   `unreached:`;
//! - `ci/tools.tsv`, a package's row: its `owner:`, and the same columns,
//!   each spelling a program and its verb;
//! - `docs/desktop/settings.tsv`, a key of GNOME's the row `refused`: owned
//!   by no one, named by no part of atomos.
//!
//! A spelling is `<kind> <text>`, and its kind says what the owner does
//! with it, and so where another place's spelling of it is found:
//!
//! - `path`: a file the owner opens -- a literal of Rust code, tests' and
//!   fuzz targets' too, whose value is the path; `*` stands for one
//!   component of it, a process's `self`, its number or a format's `{pid}`;
//! - `command`: a program and its verb the owner starts -- in Rust code,
//!   tests' too, a literal that is the program or a path ending in it with
//!   a literal of the verb later in its expression, or a script that runs
//!   it, its options between; in a file of a crate's data, a script's line
//!   that runs it;
//! - `word`: a name the owner writes -- a string of the product's code
//!   that holds it as a word of its own, or a word of the code itself, as a
//!   proxy's method would be called; a line of a file of a crate's data
//!   that holds it as a word;
//! - `line`: a line the owner writes -- a line of a string of the product's
//!   code, or of a file of a crate's data, that is the text alone.
//!
//! A word stands alone where the characters beside it are no letter, digit,
//! `-` or `_`. The product's code is a crate's code outside its tests --
//! its `src/` and its build script, an item a test's attribute is on left
//! out -- and the fuzz targets; a crate's data, every UTF-8 file under its
//! `data/`. A Rust file is read by the compiler's lexer, its comments gone
//! and each literal one token, read by its value ([`crate::helpers`]); a
//! file of data by lines, and a script's line by its words, which white
//! space and quotes part, and the shell's operators end a command. A Rust
//! file that holds a spelling's text and the lexer refuses is a finding
//! (fail closed); a file of data that is no UTF-8 is no text and is passed.
//!
//! The owner is the module its row's `through:` item lies in: that
//! module's files and those beneath it -- the crate's `src/` where the item
//! is at the crate's root --, and in a file of a module above it the span
//! that holds it in line, from its `mod` to its closing brace, alone. The
//! rest of its crate, a crate's root that declares it, its tests and its
//! data spell the interface through the item as every other place does.
//!
//! A row names one item for all its spellings: one typed function or
//! constant per interface, not per spelling (the reading of decision 0412
//! point 10, the coordinator's ruling of 2026-12-29), so that the
//! interface is met one way; a public constant per spelling would hand
//! every crate the text again.
//!
//! Each row is held both ways: every file of `beside:` spells what its row
//! owns, or it leaves the row, and is there; the owner's `through:` is a
//! public item its crate defines -- a function, a constant, a static or a
//! type, at the module path written, its modules each a public `mod` of
//! their crate --, C-SPELLINGS-2's; and a row that owns spellings says why no construction reaches
//! them (decision 0412 point 10). What the rule cannot see, said: a
//! spelling put together from pieces at run time, which review holds.

mod cases;

use crate::domains::in_crate;
use crate::helpers::{Kind as Lexed, Lexeme, every_lexeme, production_lexemes};
use crate::syntax::{self, is_production, is_rust, within_crate};
use crate::{Class, Finding, Reach, Reads, Rule, Set, Tree, lists, settings, technologies, tools};

/// The rule's id (decision 0279).
const ID: &str = "C-SPELLINGS-1";

/// The id of the rule over the owners' items (decision 0279).
const THROUGH_ID: &str = "C-SPELLINGS-2";

/// The table of the host's tools, whose rows may own a program's spellings,
/// read by its one reader ([`tools`]).
const TOOLS: &str = tools::LIST;

/// The crates, whose code and data the rule reads.
const CRATES: &str = "crates/";

/// The fuzz targets, code of the product's kind.
const FUZZ_TARGETS: &str = "fuzz/targets/";

/// This module, whose cases write the spellings they find.
const OWN: &str = "crates/atomos-conformance/src/spellings/";

/// The tables, which every file is judged by.
const TABLES: &[&str] = &[technologies::TABLE, TOOLS, settings::TABLE];

/// What the rule reads: the crates, the fuzz targets and the tables.
const PLACES: &[&str] = &[
    CRATES,
    FUZZ_TARGETS,
    technologies::TABLE,
    TOOLS,
    settings::TABLE,
];

/// The keyed column of a tool's row that names the crate owning its
/// spellings.
const OWNER: &str = "owner";

/// What an owner does with a spelling, and so where another's is found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// A file it opens.
    Path,
    /// A program and its verb it starts.
    Command,
    /// A name it writes.
    Word,
    /// A line it writes.
    Line,
}

impl Form {
    /// Every form, in the order the tables' words are offered.
    const ALL: [Self; 4] = [Self::Path, Self::Command, Self::Word, Self::Line];

    /// The form's word in a table.
    fn word(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Command => "command",
            Self::Word => "word",
            Self::Line => "line",
        }
    }

    /// Whether another place's spelling of it is found in tests too: a file
    /// opened and a program started are, a name or a line a test writes as
    /// its fixture or its fake's is not.
    fn held_in_tests(self) -> bool {
        matches!(self, Self::Path | Self::Command)
    }
}

/// A spelling of an interface.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Spelling {
    /// What the owner does with it.
    form: Form,
    /// The path, the program, the word or the line.
    text: String,
    /// A command's verb.
    verb: String,
}

impl Spelling {
    /// The spelling a table's entry writes, `<kind> <text>` -- a command's
    /// text a program and its verb --, or none where it is no spelling.
    fn read(entry: &str) -> Option<Self> {
        let (word, text) = entry.split_once(' ')?;
        let form = Form::ALL.into_iter().find(|form| form.word() == word)?;
        let text = text.trim();
        let (text, verb) = match form {
            Form::Command => {
                let (program, verb) = text.split_once(' ')?;
                (program, verb.trim())
            }
            Form::Path | Form::Word | Form::Line => (text, ""),
        };
        let whole = |part: &str| !part.is_empty() && !part.contains(char::is_whitespace);
        let read = match form {
            Form::Command => whole(text) && whole(verb),
            Form::Path => text.starts_with('/') && whole(text),
            Form::Word => whole(text),
            Form::Line => !text.is_empty(),
        };
        read.then(|| Self {
            form,
            text: text.to_owned(),
            verb: verb.to_owned(),
        })
    }

    /// How a finding names it.
    fn said(&self) -> String {
        match self.form {
            Form::Command => format!("{} {}", self.text, self.verb),
            Form::Path | Form::Word | Form::Line => self.text.clone(),
        }
    }

    /// A run of bytes a file that spells it holds as written: a file
    /// without one of its spellings' is not lexed.
    fn needle(&self) -> &str {
        match self.form {
            Form::Path => self
                .text
                .rsplit('/')
                .find(|part| !part.is_empty() && *part != "*")
                .unwrap_or(&self.text),
            Form::Command | Form::Word | Form::Line => &self.text,
        }
    }
}

/// A row of a table that owns spellings.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Owned {
    /// The table.
    table: &'static str,
    /// Its line there, from one.
    line: usize,
    /// The interface, as the row names it.
    interface: String,
    /// The crate that owns it, or none for a spelling no one may write.
    owner: Option<String>,
    /// Its spellings.
    spellings: Vec<Spelling>,
    /// The files beside the owner that write them too.
    beside: Vec<String>,
    /// The owner's item every other place goes through, by its path.
    through: Option<String>,
    /// The record that refuses a spelling no one may write.
    refused_by: String,
}

/// What a row of a table that owns spellings says of them, read from its
/// keyed columns: the spellings, the files beside the owner, the item they
/// are spelled through and why no construction reaches them.
struct Columns {
    /// The spellings, as written.
    spellings: Vec<String>,
    /// The files beside the owner.
    beside: Vec<String>,
    /// The owner's item.
    through: Option<String>,
    /// Why no construction reaches them.
    unreached: Option<String>,
}

/// A finding of the rule at `line` of `path`, saying `message`.
fn at(path: &str, line: usize, message: String) -> Finding {
    lists::finding(ID, path, line, message)
}

/// The row of `table` at `line` about `interface`, owned by `owner`, as
/// its `columns` say it; and a finding there for each thing it says that
/// is no spelling, and for an owner's row that names no item, no reason or
/// no spelling.
fn owned(
    (table, line, interface): (&'static str, usize, &str),
    owner: Option<&str>,
    columns: Columns,
    findings: &mut Vec<Finding>,
) -> Option<Owned> {
    let mut said = |message: String| findings.push(at(table, line, message));
    let Some(owner) = owner else {
        if !columns.spellings.is_empty() {
            said(format!(
                "{interface} names spellings and no owner: write `{OWNER}: <crate>`, the one \
                 crate that writes them"
            ));
        } else if columns.through.is_some() || columns.unreached.is_some() {
            said(format!(
                "{interface} names an owner's item or a reason, and no owner and no spelling: \
                 take them off, or write `{OWNER}: <crate>` and `spellings: <kind> <text>`"
            ));
        }
        return None;
    };
    if columns.spellings.is_empty() {
        said(format!(
            "{interface} names an owner of its spellings, {owner}, and no spelling: write \
             `spellings: <kind> <text>` or take the owner off"
        ));
        return None;
    }
    let mut spellings = Vec::new();
    for entry in &columns.spellings {
        match Spelling::read(entry) {
            Some(spelling) => spellings.push(spelling),
            None => said(format!(
                "{interface} names the spelling `{entry}`, which is none: write `path /<path>` \
                 (`*` one component), `command <program> <verb>`, `word <word>` or `line \
                 <line>`"
            )),
        }
    }
    if columns.unreached.is_none() {
        said(format!(
            "{interface}'s spellings are read as text, and its row says no reason no \
             construction reaches them: write `unreached: <the data no type reaches>`, or \
             make them a type or an owners row (decision 0412 point 10)"
        ));
    }
    match &columns.through {
        None => said(format!(
            "{interface} names no item of {owner} that every other place spells it through: \
             write `through: <path of a function or a constant>`"
        )),
        Some(through) if crate_of(through) != owner => said(format!(
            "{interface} is spelled through {through}, which is no item of its owner, {owner}"
        )),
        Some(_) => {}
    }
    Some(Owned {
        table,
        line,
        interface: interface.to_owned(),
        owner: Some(owner.to_owned()),
        spellings,
        beside: columns.beside,
        through: columns.through,
        refused_by: String::new(),
    })
}

/// The crate an item's path begins with, as its package names it.
fn crate_of(item: &str) -> String {
    item.split("::")
        .next()
        .unwrap_or_default()
        .replace('_', "-")
}

/// The text of the file at `path` of `tree`, or none.
fn text(tree: &Tree, path: &str) -> String {
    tree.file(path).map_or_else(String::new, |bytes| {
        String::from_utf8_lossy(bytes).into_owned()
    })
}

/// Every row of the three tables that owns or refuses spellings, and a
/// finding for each that says them out of form.
fn rows(tree: &Tree, findings: &mut Vec<Finding>) -> Vec<Owned> {
    let mut rows = Vec::new();
    for technology in technologies::read(&text(tree, technologies::TABLE)).0 {
        if technology.spellings.is_empty()
            && technology.beside.is_empty()
            && technology.through.is_none()
            && technology.unreached.is_none()
        {
            continue;
        }
        let place = (technologies::TABLE, technology.line(), technology.name());
        let columns = Columns {
            spellings: technology.spellings.clone(),
            beside: technology.beside.clone(),
            through: technology.through.clone(),
            unreached: technology.unreached.clone(),
        };
        rows.extend(owned(place, technology.owner_crate(), columns, findings));
    }
    // The list's one reader keeps a row's keyed columns as written; the
    // stages a row names are the driver's, kept as written. A list it
    // refuses is C-PINS-1's finding, which reads it by the same reader.
    let listed = tools::read(&text(tree, TOOLS), &|word| Ok(vec![word.to_owned()]));
    for tool in listed.unwrap_or_default() {
        let owner = technologies::keyed_text(&tool.keyed, OWNER);
        let columns = Columns {
            spellings: technologies::keyed(&tool.keyed, technologies::SPELLINGS),
            beside: Vec::new(),
            through: technologies::keyed_text(&tool.keyed, technologies::THROUGH),
            unreached: technologies::keyed_text(&tool.keyed, technologies::UNREACHED),
        };
        rows.extend(owned(
            (TOOLS, tool.line, &tool.name),
            owner.as_deref(),
            columns,
            findings,
        ));
    }
    rows.extend(
        settings::refusals(&text(tree, settings::TABLE))
            .into_iter()
            .map(|refusal| Owned {
                table: settings::TABLE,
                line: refusal.line,
                interface: refusal.schema,
                owner: None,
                spellings: vec![Spelling {
                    form: Form::Word,
                    text: refusal.key,
                    verb: String::new(),
                }],
                beside: Vec::new(),
                through: None,
                refused_by: refusal.record,
            }),
    );
    rows
}

/// Whether `character` continues a word.
fn continues(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '-' || character == '_'
}

/// Where `text` holds `word` as a word of its own: the byte offset of the
/// first.
fn word_in(text: &str, word: &str) -> Option<usize> {
    text.match_indices(word)
        .map(|(start, _)| start)
        .find(|start| {
            let before = text[..*start].chars().next_back();
            let after = text[start + word.len()..].chars().next();
            !before.is_some_and(continues) && !after.is_some_and(continues)
        })
}

/// Whether `text` is the path `pattern` names: each component the same,
/// `*` any component but an empty one.
fn is_path(text: &str, pattern: &str) -> bool {
    let mut written = text.split('/');
    let mut named = pattern.split('/');
    loop {
        match (written.next(), named.next()) {
            (None, None) => return true,
            (Some(part), Some("*")) if !part.is_empty() => {}
            (Some(part), Some(component)) if part == component => {}
            _ => return false,
        }
    }
}

/// Whether `character` parts a script's words: white space or a quote.
fn parts(character: char) -> bool {
    character.is_whitespace() || "'\"`".contains(character)
}

/// Whether `character` ends a script's command: an operator of the
/// shell's.
fn ends(character: char) -> bool {
    ";&|()<>".contains(character)
}

/// Whether `word` is the program `program`: its name, or a path that ends
/// in it.
fn is_program(word: &str, program: &str) -> bool {
    word.strip_suffix(program)
        .is_some_and(|before| before.is_empty() || before.ends_with('/'))
}

/// Whether the script `text` runs `program` with `verb`: within one of
/// its commands, a word that is the program, then its options -- words of
/// a `-` and more --, then the verb.
fn runs(text: &str, program: &str, verb: &str) -> bool {
    text.split(ends).any(|command| {
        let words: Vec<&str> = command
            .split(parts)
            .filter(|word| !word.is_empty())
            .collect();
        words.iter().enumerate().any(|(index, word)| {
            is_program(word, program)
                && words[index + 1..]
                    .iter()
                    .find(|word| !(word.starts_with('-') && word.len() > 1))
                    .is_some_and(|word| *word == verb)
        })
    })
}

/// For each of `lexemes`, whether a literal `verb` follows it in its
/// expression: before the next `;`, and before a `,` or a block's `}` that
/// lies outside the brackets around it -- an argument beside it, and a
/// method called on what holds it, stay in; the next arm of a `match`, the
/// next element of a list and the next item do not. Read in one pass from
/// the end.
fn verb_later(lexemes: &[Lexeme], verb: &str) -> Vec<bool> {
    // The depth of the lexeme read, in brackets, counted from the file's
    // end; and the shallowest depth of a `,` or a `}` between it and the
    // nearest verb ahead, which a lexeme reaches only from as deep or
    // shallower. The nearest verb has the fewest of them between.
    let mut depth: isize = 0;
    let mut reach: Option<isize> = None;
    let mut later: Vec<bool> = lexemes
        .iter()
        .rev()
        .map(|lexeme| {
            match &lexeme.kind {
                Lexed::Punct(';', _) => reach = None,
                Lexed::Punct(',', _) => reach = reach.map(|reach| reach.min(depth)),
                Lexed::Edge('}') => {
                    reach = reach.map(|reach| reach.min(depth));
                    depth += 1;
                }
                Lexed::Edge(')' | ']') => depth += 1,
                Lexed::Edge('(' | '[' | '{') => depth -= 1,
                Lexed::Text(text) if text == verb => {
                    let follows = reach.is_some_and(|reach| depth <= reach);
                    reach = Some(isize::MAX);
                    return follows;
                }
                _ => {}
            }
            reach.is_some_and(|reach| depth <= reach)
        })
        .collect();
    later.reverse();
    later
}

/// A place in a file: its line and column, from one.
type Place = (usize, usize);

/// Where the lexemes of a Rust file spell `spelling`, read as its form
/// says.
fn in_code(lexemes: &[Lexeme], spelling: &Spelling) -> Vec<Place> {
    let later = match spelling.form {
        Form::Command => verb_later(lexemes, &spelling.verb),
        Form::Path | Form::Word | Form::Line => Vec::new(),
    };
    lexemes
        .iter()
        .enumerate()
        .filter(|(index, lexeme)| match (&lexeme.kind, spelling.form) {
            (Lexed::Text(text), Form::Path) => is_path(text, &spelling.text),
            (Lexed::Text(text), Form::Command) => {
                (is_program(text, &spelling.text) && later.get(*index) == Some(&true))
                    || runs(text, &spelling.text, &spelling.verb)
            }
            (Lexed::Text(text), Form::Word) => word_in(text, &spelling.text).is_some(),
            (Lexed::Name(name), Form::Word) => *name == spelling.text,
            (Lexed::Text(text), Form::Line) => {
                text.lines().any(|line| line.trim() == spelling.text)
            }
            _ => false,
        })
        .map(|(_, lexeme)| (lexeme.line, lexeme.column))
        .collect()
}

/// Where the text of a file of data spells `spelling`, line by line.
fn in_data(text: &str, spelling: &Spelling) -> Vec<Place> {
    text.lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let column = match spelling.form {
                Form::Path => None,
                Form::Command => runs(line, &spelling.text, &spelling.verb)
                    .then(|| line.len() - line.trim_start().len()),
                Form::Word => word_in(line, &spelling.text),
                Form::Line => {
                    (line.trim() == spelling.text).then(|| line.len() - line.trim_start().len())
                }
            };
            column.map(|column| (index + 1, column + 1))
        })
        .collect()
}

/// How a file is read: Rust's lexemes, every one and its product's code's,
/// or the lines of a crate's data.
enum Read {
    /// A Rust file: every lexeme, and those of the product's code where
    /// the file is the product's.
    Code {
        /// Every lexeme.
        every: std::sync::Arc<[Lexeme]>,
        /// The product's code's, where the file is the product's.
        production: Option<std::sync::Arc<[Lexeme]>>,
    },
    /// A file of a crate's data, as text.
    Data(String),
}

/// Whether `path` is a file of a crate's data.
fn is_data(path: &str) -> bool {
    in_crate(path).is_some() && within_crate(path).starts_with("data/")
}

/// The file at `path`, read as the rule reads it; none where it is neither
/// Rust nor data the rule reads, or holds none of `needles`; or the finding
/// that it is no Rust the rule can read.
fn read(path: &str, bytes: &[u8], needles: &[&str]) -> Option<Result<Read, Finding>> {
    let rust = is_rust(path) && (path.starts_with(CRATES) || path.starts_with(FUZZ_TARGETS));
    if !(rust || is_data(path))
        || !needles
            .iter()
            .any(|needle| syntax::holds(bytes, needle.as_bytes()))
    {
        return None;
    }
    if rust {
        let product = is_production(path) || path.starts_with(FUZZ_TARGETS);
        // The product's code is every lexeme but the tests', no deeper:
        // it lexes wherever every lexeme does.
        let read = every_lexeme(path, bytes, ID).map(|every| Read::Code {
            every,
            production: product
                .then(|| production_lexemes(path, bytes, ID).ok())
                .flatten(),
        });
        Some(read)
    } else {
        std::str::from_utf8(bytes)
            .ok()
            .map(|text| Ok(Read::Data(text.to_owned())))
    }
}

/// Where the file read as `read` spells `spelling`.
fn spelled(read: &Read, spelling: &Spelling) -> Vec<Place> {
    match read {
        Read::Code { every, production } => {
            if spelling.form.held_in_tests() {
                in_code(every, spelling)
            } else {
                production
                    .as_ref()
                    .map_or_else(Vec::new, |production| in_code(production, spelling))
            }
        }
        Read::Data(text) => in_data(text, spelling),
    }
}

/// The finding that `path` spells `spelling` of `row` at `place`.
fn misspelt(path: &str, (line, column): Place, row: &Owned, spelling: &Spelling) -> Finding {
    let said = spelling.said();
    let interface = &row.interface;
    let message = match (&row.owner, spelling.form) {
        (None, _) => format!(
            "names {said}, a key of {interface} no part of atomos reads, writes or defaults: {} \
             refuses it on its line {}, by {}",
            row.table, row.line, row.refused_by
        ),
        (Some(_), form) => {
            let owner = owner_said(row);
            let through = row.through.as_deref().unwrap_or("its owner's item");
            let (does, what) = match form {
                Form::Path => ("opens", "read it"),
                Form::Command => ("starts", "start it"),
                Form::Word | Form::Line => ("writes", "write it"),
            };
            format!(
                "{does} {interface}, {said}, outside {owner}, which alone spells it ({}, line \
                 {}): {what} through {through}",
                row.table, row.line
            )
        }
    };
    Finding {
        path: path.to_owned(),
        line,
        column,
        rule: ID,
        message,
    }
}

/// The modules of the owner's crate the item `through` lies in, from the
/// crate's root; none where the row names no item of its owner's (another
/// finding), and the owner is its whole crate.
fn modules_of(row: &Owned) -> Option<Vec<&str>> {
    let through = row.through.as_deref()?;
    let owner = row.owner.as_deref()?;
    (crate_of(through) == owner).then(|| {
        let mut modules: Vec<&str> = through.split("::").skip(1).collect();
        modules.pop();
        modules
    })
}

/// The place that alone spells what `row` owns, as a module path: the
/// module its `through:` item lies in, or its owner's crate.
fn owner_said(row: &Owned) -> String {
    let owner = row.owner.as_deref().unwrap_or_default();
    match modules_of(row) {
        Some(modules) => std::iter::once(owner.replace('-', "_"))
            .chain(modules.into_iter().map(str::to_owned))
            .collect::<Vec<_>>()
            .join("::"),
        None => owner.to_owned(),
    }
}

/// How much of a file is the owner's of a row.
#[derive(Debug, PartialEq, Eq)]
enum Owning {
    /// The whole file: a file of the module the row's item lies in, or of
    /// a module beneath it; any file of the owner's crate where the row
    /// names no item of it.
    Whole,
    /// The span of the module the item lies in, which a file of a module
    /// above it holds in line: from its `mod` to its closing brace.
    Within(Place, Place),
    /// None of it.
    Not,
}

/// The span of the module `modules` names within `items` -- each a `mod`
/// in line in the one before --; none where one of them is a file of its
/// own, or not there.
fn in_line(items: &[syn::Item], modules: &[&str]) -> Option<(Place, Place)> {
    let (module, rest) = modules.split_first()?;
    let declared = items.iter().find_map(|item| match item {
        syn::Item::Mod(declared) if declared.ident == module => Some(declared),
        _ => None,
    })?;
    let (brace, inner) = declared.content.as_ref()?;
    if rest.is_empty() {
        Some((
            syntax::place(declared.mod_token.span),
            syntax::place(brace.span.close()),
        ))
    } else {
        in_line(inner, rest)
    }
}

/// How much of the file at `path`, of `bytes`, is the owner's of `row`:
/// the files of the module its `through:` item lies in and of the modules
/// beneath it -- the crate's `src/` where the item is at its root --; in a
/// file of a module above it, the span that holds the module in line
/// alone, where it does; any file of the crate where the row names no item
/// of it.
fn owning(row: &Owned, path: &str, bytes: &[u8]) -> Owning {
    let Some(krate) = in_crate(path).filter(|krate| Some(krate.folder) == row.owner.as_deref())
    else {
        return Owning::Not;
    };
    let Some(modules) = modules_of(row) else {
        return Owning::Whole;
    };
    let within = krate.within;
    let joined = modules.join("/");
    let beneath = if modules.is_empty() {
        "src/".to_owned()
    } else {
        format!("src/{joined}/")
    };
    if within.starts_with(&beneath)
        || within == format!("src/{joined}.rs")
        || within == format!("src/{joined}/mod.rs")
    {
        return Owning::Whole;
    }
    let above = (0..modules.len()).find(|depth| {
        let named = modules[..*depth].join("/");
        if *depth == 0 {
            within == "src/lib.rs"
        } else {
            within == format!("src/{named}.rs") || within == format!("src/{named}/mod.rs")
        }
    });
    above
        .and_then(|depth| {
            let file = syntax::read(path, bytes, ID).ok()?;
            in_line(&file.items, &modules[depth..])
        })
        .map_or(Owning::Not, |(from, to)| Owning::Within(from, to))
}

/// Every place of the tree's code and data that spells what a row owns
/// outside its owner and the files beside it; every file beside an owner
/// that spells none of it, or is not there; and every row out of form.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    let rows = rows(tree, &mut findings);
    let needles: Vec<&str> = rows
        .iter()
        .flat_map(|row| row.spellings.iter().map(Spelling::needle))
        .collect();
    let mut used: Vec<(usize, &str)> = Vec::new();
    for (path, bytes) in tree.under(&[CRATES, FUZZ_TARGETS]) {
        if path.starts_with(OWN) {
            continue;
        }
        let read = match read(path, bytes, &needles) {
            None => continue,
            Some(Err(unread)) => {
                // A file beside an owner the lexer refuses is said once,
                // as no Rust; what it spells is unknown.
                used.extend(
                    rows.iter()
                        .enumerate()
                        .filter(|(_, row)| row.beside.iter().any(|file| file == path))
                        .map(|(index, _)| (index, path)),
                );
                findings.push(unread);
                continue;
            }
            Some(Ok(read)) => read,
        };
        for (index, row) in rows.iter().enumerate() {
            let owned = owning(row, path, bytes);
            if owned == Owning::Whole {
                continue;
            }
            let beside = row.beside.iter().any(|file| file == path);
            for spelling in &row.spellings {
                let mut places = spelled(&read, spelling);
                if let Owning::Within(from, to) = owned {
                    places.retain(|place| *place < from || *place > to);
                }
                if beside {
                    if !places.is_empty() {
                        used.push((index, path));
                    }
                } else {
                    findings.extend(
                        places
                            .into_iter()
                            .map(|place| misspelt(path, place, row, spelling)),
                    );
                }
            }
        }
    }
    for (index, row) in rows.iter().enumerate() {
        for file in row.beside.iter().filter(|file| tree.judges(file)) {
            if !tree.holds(file) {
                findings.push(at(
                    file,
                    0,
                    format!(
                        "is beside the owner of {} in {}, line {}, and is not there: point the \
                         row at where it went, or take it off",
                        row.interface, row.table, row.line
                    ),
                ));
            } else if !used.contains(&(index, file.as_str())) {
                findings.push(at(
                    file,
                    0,
                    format!(
                        "is beside the owner of {} in {}, line {}, and spells none of it: take \
                         it off the row",
                        row.interface, row.table, row.line
                    ),
                ));
            }
        }
    }
    findings
}

/// Every item an owner's row names that its crate does not define, at the
/// row: the rows out of form are C-SPELLINGS-1's.
fn through(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for row in rows(tree, &mut Vec::new()) {
        if let (Some(through), Some(owner)) = (&row.through, &row.owner)
            && crate_of(through) == *owner
            && defines(tree, through) == Some(false)
        {
            findings.push(lists::finding(
                THROUGH_ID,
                row.table,
                row.line,
                format!(
                    "{} is spelled through {through}, which {owner} does not define as a public \
                     function, constant, static or type",
                    row.interface
                ),
            ));
        }
    }
    findings
}

/// The root file of the crate `name`: its `src/lib.rs` where the tree
/// holds one, else where a crate of the flat layout would have it.
fn root_of(tree: &Tree, name: &str) -> String {
    tree.under(&[CRATES])
        .map(|(path, _)| path)
        .find(|path| {
            in_crate(path).is_some_and(|krate| krate.folder == name && krate.within == "src/lib.rs")
        })
        .map_or_else(|| format!("{CRATES}{name}/src/lib.rs"), str::to_owned)
}

/// Whether `item` is public and named `name`: a function, a constant, a
/// static or a type.
fn public_named(item: &syn::Item, name: &str) -> bool {
    let (visibility, ident) = match item {
        syn::Item::Fn(function) => (&function.vis, &function.sig.ident),
        syn::Item::Const(constant) => (&constant.vis, &constant.ident),
        syn::Item::Static(value) => (&value.vis, &value.ident),
        syn::Item::Struct(structure) => (&structure.vis, &structure.ident),
        syn::Item::Enum(enumeration) => (&enumeration.vis, &enumeration.ident),
        syn::Item::Type(alias) => (&alias.vis, &alias.ident),
        _ => return false,
    };
    matches!(visibility, syn::Visibility::Public(_)) && ident == name
}

/// Whether `items`, of a module whose modules' files lie in `directory`,
/// define the public item `name` within `modules` -- each a `mod` of the
/// one before, in line or in a file of its own; none where a file of them
/// is no Rust (another rule's finding).
fn found(
    tree: &Tree,
    directory: &str,
    items: &[syn::Item],
    modules: &[&str],
    name: &str,
) -> Option<bool> {
    let Some((module, rest)) = modules.split_first() else {
        return Some(items.iter().any(|item| public_named(item, name)));
    };
    let Some(declared) = items.iter().find_map(|item| match item {
        syn::Item::Mod(declared)
            if declared.ident == module && matches!(declared.vis, syn::Visibility::Public(_)) =>
        {
            Some(declared)
        }
        _ => None,
    }) else {
        return Some(false);
    };
    let inner = format!("{directory}/{module}");
    if let Some((_, inline)) = &declared.content {
        return found(tree, &inner, inline, rest, name);
    }
    let candidates = [format!("{inner}.rs"), format!("{inner}/mod.rs")];
    let Some(file) = candidates
        .iter()
        .find(|candidate| tree.file(candidate).is_some())
    else {
        return Some(false);
    };
    let parsed = syntax::read(file, tree.file(file)?, ID).ok()?;
    found(tree, &inner, &parsed.items, rest, name)
}

/// Whether the tree defines the public item at the module path `item`;
/// none where a file of its modules is no Rust.
fn defines(tree: &Tree, item: &str) -> Option<bool> {
    let segments: Vec<&str> = item.split("::").collect();
    let (name, path) = segments.split_last()?;
    let root = root_of(tree, &crate_of(item));
    let Some(bytes) = tree.file(&root) else {
        return Some(false);
    };
    let parsed = syntax::read(&root, bytes, ID).ok()?;
    let directory = root.rsplit_once('/').map_or("", |(directory, _)| directory);
    found(
        tree,
        directory,
        &parsed.items,
        path.get(1..).unwrap_or_default(),
        name,
    )
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}7a rule 19 owned spellings",
    holds: "an external interface's spelling that no type reaches is written by its owner \
            alone, the places its row grants beside it and nowhere else, as ci/technologies.tsv, \
            ci/tools.tsv and docs/desktop/settings.tsv say",
    // Positive (decision 0279, 0412 point 10): the tables state each
    // interface's owner and its spellings, and the places that spell one
    // are held equal to the owner and the files its row names, both ways;
    // each row names why no construction reaches what it owns, and the
    // owner's item it is spelled through, which C-SPELLINGS-2 finds.
    class: Class::Positive,
    set: Set::Lint,
    // A spelling's finding rests on its file and the tables; a file beside
    // an owner's on that file and the tables; a row's on its table.
    reach: Reach::File {
        kinds: &[],
        context: TABLES,
    },
    places: PLACES,
    // A file's lexemes, and the syntax tree of a module above an owner's
    // that holds it in line.
    reads: Reads::Rust,
    check,
    breakers: cases::BREAKERS,
    passers: cases::PASSERS,
};

/// The owners' items: every row's item every other place goes through is
/// what its owner exports.
pub(crate) const THROUGH: Rule = Rule {
    id: THROUGH_ID,
    paragraph: "\u{a7}7a rule 19 owned spellings",
    holds: "the item an owned spelling's row names every other place spells it through is a \
            public function, constant, static or type its owner's crate defines at that path",
    // Positive (decision 0279): each row's item matched to the owner's
    // crate, read by its module paths as the compiler resolves them.
    class: Class::Positive,
    set: Set::Lint,
    // An item's module may lie in any file of its crate.
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
    check: through,
    breakers: cases::THROUGH_BREAKERS,
    passers: cases::THROUGH_PASSERS,
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::Instant;

    use atomos_testkit::timeout::Timeout;

    use super::{
        Form, RULE, Spelling, cases, defines, every_lexeme, in_code, is_path, runs, verb_later,
        word_in,
    };
    use crate::{Finding, Scope, Tree};

    /// What the rule says of `tree`, each finding as the driver shows it,
    /// in the order of their places.
    fn said(tree: &Tree) -> Vec<String> {
        let mut found = (RULE.check)(tree);
        found.sort();
        found.iter().map(Finding::to_string).collect()
    }

    /// What the rule says of its breaker named `name`.
    fn breaker(name: &str) -> Vec<String> {
        let case = RULE
            .breakers
            .iter()
            .find(|case| case.name == name)
            .expect("a breaker of that name");
        said(&case.tree())
    }

    /// How the rule is cited after each finding.
    const CITED: &str = "(C-SPELLINGS-1, \u{a7}7a rule 19 owned spellings)";

    mod findings {
        use super::super::THROUGH;
        use super::{CITED, breaker};

        /// Verifies: REQ-CI-6179. Technique: partition (a path in a fuzz
        /// target, in a test's format). Oracle: specification (a file the
        /// owner opens is opened by its owner alone, tests too).
        /// A path is found at the literal that is it, saying its owner and
        /// the item to read it through.
        #[test]
        fn a_path_is_found_at_its_literal_in_tests_and_fuzz_targets_too() {
            assert_eq!(
                breaker("the mount table opened in a fuzz target, a process's own"),
                [format!(
                    "fuzz/targets/read_mounts.rs:1:21: opens the mount table, /proc/*/mountinfo, \
                     outside atomos_mounts, which alone spells it (ci/technologies.tsv, line 4): read \
                     it through atomos_mounts::table {CITED}"
                )]
            );
            assert_eq!(
                breaker("the mount table opened by a test, a process's by its number in a format")
                    .len(),
                1
            );
        }

        /// Verifies: REQ-CI-6179. Technique: partition (a line of a raw
        /// string, of a macro's string, of a unit template). Oracle:
        /// specification (C-HARDENING-2: one module writes units).
        /// A unit's section is found at the string that writes it, or at the
        /// line of a crate's data, each of its sections once.
        #[test]
        fn a_line_is_found_in_the_product_s_strings_and_its_data() {
            assert_eq!(
                breaker("a section alone on a line of a raw string"),
                [format!(
                    "crates/atomos-alpha/src/lib.rs:1:24: writes unit files, [Unit], outside \
                     atomos_modules::systemd, which alone spells it (ci/technologies.tsv, line 5): \
                     write it \
                     through atomos_modules::systemd::install {CITED}"
                )]
            );
            let timer = breaker("a timer's section in a macro's string");
            assert!(
                timer.len() == 2 && timer[0].contains("[Install]") && timer[1].contains("[Timer]"),
                "{timer:?}"
            );
            let data = breaker("a unit template of a crate's data");
            assert_eq!(data.len(), 2, "{data:?}");
            assert!(
                data[0].starts_with(
                    "crates/atomos-alpha/data/atomos-alpha.service:2:1: writes unit files, [Unit],"
                ) && data[1].starts_with(
                    "crates/atomos-alpha/data/atomos-alpha.service:5:3: writes unit files, \
                         [Service],"
                ),
                "{data:?}"
            );
        }

        /// Verifies: REQ-CI-6179. Technique: partition (a constant, a
        /// byte string, a macro's word, a build script, a C string).
        /// Oracle: specification (C-PROCESS-3: the client alone names the
        /// manager's method).
        /// A word is found in a string and as a word of the code, in the
        /// product's code and the fuzz targets.
        #[test]
        fn a_word_is_found_in_strings_and_as_the_code_s_word() {
            assert_eq!(
                breaker("the method named by a constant of Files' launcher"),
                [format!(
                    "crates/atomos-files/src/launcher.rs:2:25: writes the manager's methods, \
                     StartTransientUnit, outside atomos_client::manager, which alone spells it \
                     (ci/technologies.tsv, line 6): write it through atomos_client::manager::start \
                     {CITED}"
                )]
            );
            let places: Vec<String> = breaker(
                "a proxy's method called, in a byte string, a macro's tokens, a build script and \
                 a fuzz target's C string",
            )
            .iter()
            .map(|finding| finding.split(": ").next().unwrap_or_default().to_owned())
            .collect();
            assert_eq!(
                places,
                [
                    "crates/atomos-alpha/build.rs:1:21",
                    "crates/atomos-alpha/src/manager.rs:2:13",
                    "crates/atomos-alpha/src/manager.rs:3:39",
                    "fuzz/targets/read_unit.rs:1:28",
                ]
            );
        }

        /// Verifies: REQ-CI-6179. Technique: partition (another module of
        /// the owner's crate, a test of it). Oracle: specification
        /// (C-HARDENING-2, C-HELPERS-3: the unit module and the mount
        /// table's library code alone, not their crates).
        /// A spelling in the owner's crate outside the module its item lies
        /// in is found.
        #[test]
        fn the_owner_s_crate_outside_its_module_is_no_owner() {
            assert_eq!(
                breaker(
                    "the owner's crate outside the owner's module: another module of the \
                     modules' crate writes a section, a test of the mounts' crate opens the table"
                ),
                [
                    format!(
                        "crates/atomos-modules/src/k3s.rs:1:33: writes unit files, [Service], \
                         outside atomos_modules::systemd, which alone spells it \
                         (ci/technologies.tsv, line 5): write it through \
                         atomos_modules::systemd::install {CITED}"
                    ),
                    format!(
                        "crates/atomos-mounts/tests/table.rs:2:36: opens the mount table, \
                         /proc/*/mountinfo, outside atomos_mounts, which alone spells it \
                         (ci/technologies.tsv, line 4): read it through atomos_mounts::table {CITED}"
                    ),
                ]
            );
        }

        /// Verifies: REQ-CI-6179. Technique: partition (a crate's root that
        /// declares the owner's module as a file of its own; one that holds
        /// it in line). Oracle: specification (C-HARDENING-2 and
        /// C-PROCESS-3: the unit module and the client's manager alone, not
        /// the files that declare them).
        /// A spelling in a file above the owner's module is found, but
        /// within the span that holds the module in line.
        #[test]
        fn a_file_above_the_owner_s_module_owns_only_what_it_holds_in_line() {
            assert_eq!(
                breaker(
                    "files above the owners' modules: a crate's root that declares the unit \
                     module as a file and writes a drop-in, and one that holds the manager in \
                     line and names its method beside it"
                ),
                [
                    format!(
                        "crates/atomos-client/src/lib.rs:4:17: writes the manager's methods, \
                         StartTransientUnit, outside atomos_client::manager, which alone spells \
                         it (ci/technologies.tsv, line 6): write it through \
                         atomos_client::manager::start {CITED}"
                    ),
                    format!(
                        "crates/atomos-modules/src/lib.rs:2:22: writes unit files, [Service], \
                         outside atomos_modules::systemd, which alone spells it \
                         (ci/technologies.tsv, line 5): write it through \
                         atomos_modules::systemd::install {CITED}"
                    ),
                ]
            );
        }

        /// Verifies: REQ-CI-6179. Technique: partition (the program by its
        /// name, by its path, in a script, in a crate's data). Oracle:
        /// specification (C-HELPERS-5: one verifier of units, 2026-12-18).
        /// A command is found where its program's literal has its verb later
        /// in the statement, and where a script runs it.
        #[test]
        fn a_command_is_found_by_its_program_and_its_verb() {
            assert_eq!(
                breaker("the verifier by its path"),
                [format!(
                    "crates/atomos-alpha/src/lib.rs:1:12: starts systemd, systemd-analyze verify, \
                     outside atomos_testkit::systemd, which alone spells it (ci/tools.tsv, line 4): \
                     start \
                     it through atomos_testkit::systemd::verify {CITED}"
                )]
            );
            for name in [
                "the verifier by name, and verify in the same statement, in a test",
                "a script that runs it with options",
            ] {
                assert_eq!(breaker(name).len(), 1, "{name}");
            }
            assert_eq!(
                breaker("a script of a crate's data that runs it")
                    .iter()
                    .map(|finding| finding.split(": ").next().unwrap_or_default())
                    .collect::<Vec<_>>(),
                ["crates/atomos-alpha/data/check:2:3"]
            );
        }

        /// Verifies: REQ-CI-6179. Technique: partition (code, data).
        /// Oracle: specification (decision 0340, R22.61: no part of atomos
        /// reads, writes or defaults the lock's switches).
        /// A key the settings refuse is found wherever it is named, and says
        /// the record that refuses it.
        #[test]
        fn a_refused_key_is_found_in_code_and_data() {
            assert_eq!(
                breaker("a settings daemon that reads lock-enabled"),
                [format!(
                    "crates/atomos-settingsd/src/idle.rs:1:40: names lock-enabled, a key of \
                     org.gnome.desktop.screensaver no part of atomos reads, writes or defaults: \
                     docs/desktop/settings.tsv refuses it on its line 3, by 0340 {CITED}"
                )]
            );
            assert_eq!(
                breaker("a schema's override that sets it off")
                    .iter()
                    .map(|finding| finding.split(": ").next().unwrap_or_default())
                    .collect::<Vec<_>>(),
                ["crates/atomos-alpha/data/00-atomos.gschema.override:2:1"]
            );
            assert_eq!(
                breaker("the lockdown key in a macro's string"),
                [format!(
                    "crates/atomos-shell/src/lock.rs:1:13: names disable-lock-screen, a key of \
                     org.gnome.desktop.lockdown no part of atomos reads, writes or defaults: \
                     docs/desktop/settings.tsv refuses it on its line 4, by 0340 {CITED}"
                )]
            );
            assert_eq!(
                breaker("a build script's dconf text")
                    .iter()
                    .map(|finding| finding.split(": ").next().unwrap_or_default())
                    .collect::<Vec<_>>(),
                ["crates/atomos-alpha/build.rs:1:18"]
            );
        }

        /// Verifies: REQ-CI-6179. Technique: partition (a grant that
        /// spells nothing, one gone, a file no Rust). Oracle: specification
        /// (a row is held both ways; a file the rule cannot read fails
        /// closed).
        /// A file beside an owner that spells none of its row, or is gone,
        /// is found at its path; a file that names a spelling and does not
        /// lex, as no Rust.
        #[test]
        fn a_grant_unused_or_gone_and_an_unread_file_are_found() {
            assert_eq!(
                breaker("a file beside an owner that writes no unit's section any more"),
                [format!(
                    "crates/atomos-engine/src/deliver.rs:0:0: is beside the owner of unit files in \
                     ci/technologies.tsv, line 5, and spells none of it: take it off the row {CITED}"
                )]
            );
            assert_eq!(
                breaker("a file beside an owner gone"),
                [format!(
                    "crates/atomos-engine/src/deliver.rs:0:0: is beside the owner of unit files in \
                     ci/technologies.tsv, line 5, and is not there: point the row at where it went, or \
                     take it off {CITED}"
                )]
            );
            let unread =
                breaker("sources that name a spelling and the lexer refuses, one beside an owner");
            assert!(
                unread.len() == 2
                    && unread[0].starts_with("crates/atomos-alpha/src/lib.rs:0:0: is no Rust")
                    && unread[1].starts_with("crates/atomos-engine/src/deliver.rs:0:0: is no Rust"),
                "{unread:?}"
            );
        }

        /// Verifies: REQ-CI-6179. Technique: partition (an item absent, in a
        /// module its crate lacks, past a module's file; a tool's). Oracle:
        /// specification (decision 0412 point 10: the owner exports the
        /// item every other place goes through).
        /// Each row whose owner does not define its item is found at its
        /// line; the rows whose items are defined pass.
        #[test]
        fn an_owner_s_item_not_defined_is_found_at_its_row() {
            let mut found = (THROUGH.check)(&THROUGH.breakers[0].tree());
            found.sort();
            let said: Vec<String> = found.iter().map(ToString::to_string).collect();
            let cited = "(C-SPELLINGS-2, \u{a7}7a rule 19 owned spellings)";
            assert_eq!(
                said,
                [
                    format!(
                        "ci/technologies.tsv:3:0: a is spelled through atomos_mounts::gone, which \
                         atomos-mounts does not define as a public function, constant, static or \
                         type {cited}"
                    ),
                    format!(
                        "ci/technologies.tsv:4:0: b is spelled through atomos_mounts::inner::table, \
                         which atomos-mounts does not define as a public function, constant, \
                         static or type {cited}"
                    ),
                    format!(
                        "ci/technologies.tsv:5:0: c is spelled through \
                         atomos_modules::systemd::units::install, which atomos-modules does not \
                         define as a public function, constant, static or type {cited}"
                    ),
                    format!(
                        "ci/tools.tsv:3:0: systemd is spelled through \
                         atomos_testkit::systemd::check, which atomos-testkit does not define as a \
                         public function, constant, static or type {cited}"
                    ),
                ]
            );
        }

        /// Verifies: REQ-CI-6179. Technique: partition (each way a row is
        /// out of form). Oracle: specification (decision 0412 point 10: a
        /// rule that reads text names why no construction reaches it; the
        /// owner exports the item).
        /// Each row out of form is found at its line, saying what it lacks.
        #[test]
        fn each_row_out_of_form_is_found_at_its_line() {
            let found = breaker(
                "rows out of form: another crate's item, no item, no reason, a spelling of no \
                 kind, a tool's spellings without an owner, an owner without spellings, and an \
                 item and a reason without either",
            );
            let expected = [
                "ci/technologies.tsv:3:0: d is spelled through atomos_mounts::table, which is no item \
                 of its owner, atomos-modules",
                "ci/technologies.tsv:4:0: e names no item of atomos-modules that every other place \
                 spells it through: write `through: <path of a function or a constant>`",
                "ci/technologies.tsv:5:0: f's spellings are read as text, and its row says no reason \
                 no construction reaches them: write `unreached: <the data no type reaches>`, or \
                 make them a type or an owners row (decision 0412 point 10)",
                "ci/technologies.tsv:6:0: g names the spelling `glob *.service`, which is none: write \
                 `path /<path>` (`*` one component), `command <program> <verb>`, `word <word>` or \
                 `line <line>`",
                "ci/technologies.tsv:6:0: g names the spelling `line`, which is none: write `path \
                 /<path>` (`*` one component), `command <program> <verb>`, `word <word>` or \
                 `line <line>`",
                "ci/tools.tsv:3:0: systemd names spellings and no owner: write `owner: <crate>`, \
                 the one crate that writes them",
                "ci/tools.tsv:4:0: dbus names an owner of its spellings, atomos-bus, and no \
                 spelling: write `spellings: <kind> <text>` or take the owner off",
                "ci/tools.tsv:5:0: curl names an owner's item or a reason, and no owner and no \
                 spelling: take them off, or write `owner: <crate>` and `spellings: <kind> \
                 <text>`",
            ]
            .map(|message| format!("{message} {CITED}"));
            assert_eq!(found, expected);
        }
    }

    mod owning {
        use super::super::{Owned, Owning, owner_said, owning};

        /// The row of `owner` whose item is `through`.
        fn row(owner: Option<&str>, through: Option<&str>) -> Owned {
            Owned {
                table: "ci/technologies.tsv",
                line: 1,
                interface: "x".to_owned(),
                owner: owner.map(str::to_owned),
                spellings: Vec::new(),
                beside: Vec::new(),
                through: through.map(str::to_owned),
                refused_by: String::new(),
            }
        }

        /// Verifies: REQ-CI-6179. Technique: partition (the item's module's
        /// file, `mod.rs`, a module beneath; a module above that holds it in
        /// line, one that declares it as a file of its own, one that holds
        /// another module, one that does not parse; another module, a test,
        /// another crate; an item at the root; no item, another crate's
        /// item, no owner). Oracle: specification (the compiler's module
        /// paths: a module lies in its file, its directory, or in line in a
        /// module above, its span alone).
        /// The owner's place is the module its item lies in, and in a file
        /// above it the span that holds it in line alone.
        #[test]
        fn the_owner_s_place_is_the_module_its_item_lies_in() {
            let nested = row(Some("atomos-a"), Some("atomos_a::b::c::f"));
            for (path, bytes, owns) in [
                ("crates/atomos-a/src/b/c.rs", "", Owning::Whole),
                ("crates/atomos-a/src/b/c/mod.rs", "", Owning::Whole),
                ("crates/atomos-a/src/b/c/d.rs", "", Owning::Whole),
                ("crates/atomos-a/src/lib.rs", "pub mod b;\n", Owning::Not),
                ("crates/atomos-a/src/b.rs", "pub mod c;\n", Owning::Not),
                (
                    "crates/atomos-a/src/b/mod.rs",
                    "pub mod e { }\npub mod c;\n",
                    Owning::Not,
                ),
                (
                    "crates/atomos-a/src/b.rs",
                    "const A: u8 = 0;\npub mod c {\n    pub fn f() {}\n}\n",
                    Owning::Within((2, 5), (4, 1)),
                ),
                (
                    "crates/atomos-a/src/lib.rs",
                    "pub mod b { pub mod c { pub fn f() {} } }\n",
                    Owning::Within((1, 17), (1, 39)),
                ),
                (
                    "crates/atomos-a/src/lib.rs",
                    "pub mod b { pub mod e {} }\n",
                    Owning::Not,
                ),
                (
                    "crates/atomos-a/src/lib.rs",
                    "pub mod b { pub mod c; }\n",
                    Owning::Not,
                ),
                ("crates/atomos-a/src/lib.rs", "fn f( {", Owning::Not),
                ("crates/atomos-a/src/b/e.rs", "pub mod c {}\n", Owning::Not),
                ("crates/atomos-a/src/g.rs", "", Owning::Not),
                ("crates/atomos-a/tests/b.rs", "", Owning::Not),
                ("crates/atomos-b/src/b/c.rs", "", Owning::Not),
            ] {
                assert_eq!(
                    owning(&nested, path, bytes.as_bytes()),
                    owns,
                    "{path}: {bytes}"
                );
            }
            assert_eq!(owner_said(&nested), "atomos_a::b::c");
            let root = row(Some("atomos-a"), Some("atomos_a::f"));
            assert_eq!(
                owning(&root, "crates/atomos-a/src/x/y.rs", b""),
                Owning::Whole
            );
            assert_eq!(
                owning(&root, "crates/atomos-a/src/lib.rs", b""),
                Owning::Whole
            );
            assert_eq!(
                owning(&root, "crates/atomos-a/tests/y.rs", b""),
                Owning::Not
            );
            assert_eq!(owner_said(&root), "atomos_a");
            for whole in [
                row(Some("atomos-a"), None),
                row(Some("atomos-a"), Some("atomos_b::f")),
            ] {
                assert_eq!(
                    owning(&whole, "crates/atomos-a/tests/y.rs", b""),
                    Owning::Whole
                );
                assert_eq!(owner_said(&whole), "atomos-a");
            }
            assert_eq!(
                owning(&row(None, None), "crates/atomos-a/src/lib.rs", b""),
                Owning::Not
            );
        }
    }

    mod reading {
        use super::super::Lexed;
        use super::{Form, Spelling, defines, every_lexeme, is_path, runs, verb_later, word_in};
        use crate::Tree;

        /// Verifies: REQ-CI-6179. Technique: partition (each kind, a
        /// command without its verb, a path not absolute, a word with a
        /// space, an unknown kind, an empty text). Oracle: specification
        /// (the tables' grammar, `<kind> <text>`).
        /// A table's entry reads as a spelling of its kind, or as none.
        #[test]
        fn an_entry_reads_as_a_spelling_of_its_kind_or_none() {
            let read = |entry: &str| {
                Spelling::read(entry).map(|spelling| (spelling.form, spelling.text, spelling.verb))
            };
            assert_eq!(
                read("command systemd-analyze  verify"),
                Some((
                    Form::Command,
                    "systemd-analyze".to_owned(),
                    "verify".to_owned()
                ))
            );
            assert_eq!(
                read("path /proc/*/mounts"),
                Some((Form::Path, "/proc/*/mounts".to_owned(), String::new()))
            );
            assert_eq!(
                read("line [Unit] "),
                Some((Form::Line, "[Unit]".to_owned(), String::new()))
            );
            assert_eq!(
                read("word lock-enabled"),
                Some((Form::Word, "lock-enabled".to_owned(), String::new()))
            );
            for none in [
                "command systemd-analyze",
                "command systemd-analyze verify now",
                "path proc/mounts",
                "path /a b",
                "word a b",
                "glob *.x",
                "line ",
                "word",
            ] {
                assert_eq!(read(none), None, "{none}");
            }
            for form in Form::ALL {
                assert_eq!(
                    Spelling::read(&format!("{} /x y", form.word())).is_some(),
                    matches!(form, Form::Command | Form::Line),
                    "{form:?}"
                );
            }
        }

        /// Verifies: REQ-CI-6179. Technique: boundary (a word's edges, a
        /// path's components, a script's options). Oracle: specification.
        /// A word stands alone between no letter, digit, `-` or `_`; a path
        /// is each component, `*` one that is not empty; a script runs a
        /// program where its options are between it and its verb.
        #[test]
        fn words_paths_and_scripts_are_read_at_their_edges() {
            assert_eq!(word_in("a lock-enabled.", "lock-enabled"), Some(2));
            assert_eq!(
                word_in("x-lock-enabled lock-enabled=1", "lock-enabled"),
                Some(15)
            );
            for other in [
                "scroll-lock-enabled",
                "lock-enabled_",
                "lock-enabled9",
                "lock",
            ] {
                assert_eq!(word_in(other, "lock-enabled"), None, "{other}");
            }
            assert!(is_path("/proc/self/mountinfo", "/proc/*/mountinfo"));
            assert!(is_path("/proc/{pid}/mountinfo", "/proc/*/mountinfo"));
            for other in [
                "/proc//mountinfo",
                "/proc/self/mountinfo/x",
                "/proc/mountinfo",
                "proc/self/mountinfo",
            ] {
                assert!(!is_path(other, "/proc/*/mountinfo"), "{other}");
            }
            for script in [
                "systemd-analyze verify a.service",
                "x && /usr/bin/systemd-analyze  --root=/r -q verify a",
                "(systemd-analyze verify\ta)",
                "'systemd-analyze verify a'",
                "systemd-analyze verify",
                "cd /x; systemd-analyze verify a | tee b",
            ] {
                assert!(runs(script, "systemd-analyze", "verify"), "{script}");
            }
            for other in [
                "systemd-analyze verify: a",
                "systemd-analyze - verify a",
                "systemd-analyze security verify a",
                "systemd-analyzeverify a",
                "xsystemd-analyze verify a",
                "systemd-analyze",
                "systemd-analyze --no-pager",
                "systemd-analyze; verify a",
                "systemd-analyze | verify",
                "systemd-analyze && verify a",
            ] {
                assert!(!runs(other, "systemd-analyze", "verify"), "{other}");
            }
        }

        /// Verifies: REQ-CI-6179. Technique: partition (the verb beside the
        /// program among a call's arguments, in a list, in a method called on
        /// what holds it, after an option; past a `;`, the next arm, the next
        /// element, the next item). Oracle: specification (an expression of
        /// Rust's: what a `,` or a `}` outside it, or a `;`, ends).
        /// A program's verb is read in its expression alone.
        #[test]
        fn a_program_s_verb_is_read_in_its_expression_alone() {
            let found = |code: &str| {
                let lexemes = every_lexeme("a.rs", code.as_bytes(), "\u{a7}0").expect("Rust");
                verb_later(&lexemes, "verify")
                    .iter()
                    .zip(lexemes.iter())
                    .any(|(later, lexeme)| {
                        *later
                            && matches!(&lexeme.kind, Lexed::Text(text) if text == "systemd-analyze")
                    })
            };
            for code in [
                "fn f() { command(\"systemd-analyze\").arg(\"verify\"); }",
                "fn f() { run(\"systemd-analyze\", &[\"verify\"]) }",
                "fn f() { Command::new(path(\"systemd-analyze\")).arg(\"verify\") }",
                "const A: [&str; 3] = [\"systemd-analyze\", \"--quiet\", \"verify\"];",
                "fn f() { run(\"systemd-analyze\", || { x() }, \"verify\") }",
            ] {
                assert!(found(code), "{code}");
            }
            for code in [
                "fn a() -> C { run(\"systemd-analyze\").arg(\"security\") }\n\
                 fn b() { x(\"verify\"); }",
                "fn f() { match k { A => run(\"systemd-analyze\", &[\"security\"]), \
                 B => run(\"x\", &[\"verify\"]) } }",
                "fn f() { let a = [\"systemd-analyze\"]; b(\"verify\"); }",
                "const A: [C; 2] = [run(\"systemd-analyze\"), run(\"verify\")];",
                "fn f() { if a { run(\"systemd-analyze\") } else { x(\"verify\") } }",
            ] {
                assert!(!found(code), "{code}");
            }
        }

        /// Verifies: REQ-CI-6179. Technique: partition (an item in line, in
        /// a module's file, in a `mod.rs`, private, absent; a module whose
        /// file is missing; a root that does not parse). Oracle:
        /// specification (the compiler's module paths).
        /// An owner's item is found defined at its module path, and nothing
        /// is said of a crate whose root does not parse.
        #[test]
        fn an_owner_s_item_is_found_by_its_module_path() {
            let mut tree = Tree::new();
            for (path, text) in [
                (
                    "crates/atomos-a/src/lib.rs",
                    "pub mod b;\npub mod c;\npub mod d { pub const E: u8 = 0; fn f() {} }\n\
                     pub struct S;\npub static T: u8 = 0;\npub type U = u8;\npub enum V {}\n\
                     pub use x::y;\nmod p { pub fn q() {} }\n",
                ),
                ("crates/atomos-a/src/b.rs", "pub mod g;\n"),
                ("crates/atomos-a/src/b/g.rs", "pub fn h() {}\n"),
                (
                    "crates/atomos-a/src/c/mod.rs",
                    "pub fn i() {}\npub(crate) fn o() {}\n",
                ),
            ] {
                tree.insert(path, text);
            }
            for (item, defined) in [
                ("atomos_a::b::g::h", Some(true)),
                ("atomos_a::c::i", Some(true)),
                ("atomos_a::d::E", Some(true)),
                ("atomos_a::S", Some(true)),
                ("atomos_a::T", Some(true)),
                ("atomos_a::U", Some(true)),
                ("atomos_a::V", Some(true)),
                ("atomos_a::d::f", Some(false)),
                ("atomos_a::c::o", Some(false)),
                ("atomos_a::p::q", Some(false)),
                ("atomos_a::y", Some(false)),
                ("atomos_a::b::j::h", Some(false)),
                ("atomos_a::k::h", Some(false)),
                ("atomos_b::h", Some(false)),
                ("atomos_a", Some(false)),
            ] {
                assert_eq!(defines(&tree, item), defined, "{item}");
            }
            tree.insert("crates/atomos-a/src/lib.rs", "pub mod m;\n");
            assert_eq!(defines(&tree, "atomos_a::m::n"), Some(false));
            tree.insert("crates/atomos-a/src/lib.rs", "fn f( {");
            assert_eq!(defines(&tree, "atomos_a::f"), None);
        }
    }

    /// Verifies: REQ-CI-6179. Technique: partition (a run over what a change
    /// touched: a spelling in the touched file; a file beside an owner left
    /// untouched; an owner's crate's root left untouched). Oracle:
    /// specification (decision 0279's stage 1 reads a change's files with
    /// the tables whole).
    /// A run over a change finds a spelling in the file it touched, and says
    /// nothing of the rows' files it did not read.
    #[test]
    fn a_run_over_a_change_judges_the_files_it_touched() {
        let mut tree = Tree::new();
        for (path, text) in cases::BASE {
            tree.insert(path, text);
        }
        tree.insert(
            "crates/atomos-alpha/src/lib.rs",
            "const U: &str = \"[Socket]\\n\";\n",
        );
        let touched: BTreeSet<String> = ["crates/atomos-alpha/src/lib.rs".to_owned()].into();
        let found = crate::check(&[RULE], &tree, Scope::Touched(&touched));
        assert_eq!(
            found
                .iter()
                .map(|finding| (finding.path.as_str(), finding.line))
                .collect::<Vec<_>>(),
            [("crates/atomos-alpha/src/lib.rs", 1)]
        );
        let tables: BTreeSet<String> = ["ci/technologies.tsv".to_owned()].into();
        assert_eq!(
            crate::check(&[RULE], &tree, Scope::Touched(&tables)).len(),
            1,
            "a table touched reads every file"
        );
    }

    /// Verifies: REQ-CI-6179. Technique: partition (a file of data that is
    /// no UTF-8, a crate's data beside a name the rule does not read).
    /// Oracle: specification (data that is no text is passed).
    /// A file of a crate's data that is no text names nothing.
    #[test]
    fn data_that_is_no_text_is_passed() {
        let mut tree = Tree::new();
        for (path, text) in cases::BASE {
            tree.insert(path, text);
        }
        tree.insert(
            "crates/atomos-alpha/data/picture.png",
            b"\xff\xfe[Unit]\nlock-enabled\n".to_vec(),
        );
        assert_eq!(said(&tree), Vec::<String>::new());
    }

    /// Verifies: REQ-CI-6179. Technique: stress. Oracle: specification.
    /// A statement is read once for all of its names of a program: 50,000
    /// of them before one verb and no `;` are each found within a bound,
    /// and a `;` ends what a name's statement holds.
    #[test]
    fn a_statement_is_read_once_for_all_its_names_of_a_program() {
        let text = format!(
            "fn f() {{ g({}\"verify\"); \"systemd-analyze\"; h(\"verify\"); }}",
            "\"systemd-analyze\", ".repeat(50_000)
        );
        let lexemes = every_lexeme("a.rs", text.as_bytes(), "\u{a7}0").expect("Rust");
        let spelling = Spelling {
            form: Form::Command,
            text: "systemd-analyze".to_owned(),
            verb: "verify".to_owned(),
        };
        let started = Instant::now();
        let found = in_code(&lexemes, &spelling);
        assert!(started.elapsed() < Timeout::Answer.duration());
        assert_eq!(found.len(), 50_000);
    }

    /// The cases C-HARDENING-2 refused a unit's section written as a string
    /// by, as the line had them when the owned spellings took that half
    /// over (its breakers, its exceptions and its passer, verbatim), run
    /// through this rule under the format table's row of the unit files as
    /// `ci/technologies.tsv` writes it: what the half dropped from C-HARDENING-2
    /// refused, this rule refuses (the coordinator's ruling of 2026-12-30).
    /// Its other half, a unit rendered through atomos-unit-file's typed
    /// form outside the unit module, stays C-HARDENING-2's.
    mod dropped_half {
        use super::super::RULE;
        use crate::Tree;

        /// The technology table's row of the unit files: atomos-unit-file's
        /// typed form their owner, the three files C-HARDENING-2 excepted
        /// beside it.
        const FORMATS: (&str, &str) = (
            "ci/technologies.tsv",
            "# kind: data\n# columns:\ttechnology\towner\taccess\tlibraries\tfuzz\t[kind:]\t[layer:]\t\
             [replaced:]\t[foreign:]\t[users:]\t[tests:]\t[primitives:]\t[review:]\t\
             [standard:]\t[versions:]\t[spellings:]\t[beside:]\t[through:]\t[unreached:]\twhy\n\
             systemd's unit files\tatomos-unit-file\treads and writes\t-\tread_unit_file\t\
             review: r\tspellings: line [Unit],line [Service],line [Socket],line [Timer],line [Path],\
             line [Mount],line [Automount],line [Swap],line [Slice],line [Scope],line [Install]\t\
             beside: crates/atomos-config/src/expectations/unit_files.rs,\
             crates/atomos-engine/src/deliver.rs,crates/atomos-test-image/src/layer.rs\t\
             through: atomos_unit_file::written::Unit\tunreached: a unit's text\tdecision 0200\n",
        );

        /// C-HARDENING-2's source of the unit module and its three
        /// exceptions, each writing a section, as the line had them.
        const EXCEPTIONS: [(&str, &str); 4] = [
            (
                "crates/atomos-modules/src/systemd/timer.rs",
                "use atomos_unit_file::written::{Part, Unit};\n\
                 pub fn timer() -> Unit {\n    let mut unit = Unit::new();\n    \
                 unit.push(Part::new(\"Timer\"));\n    unit\n}\n",
            ),
            (
                "crates/atomos-config/src/expectations/unit_files.rs",
                "pub const BREAKER: &str = \"[Service]\\nExecStart=\\n\";\n",
            ),
            (
                "crates/atomos-engine/src/deliver.rs",
                "pub const TOLD: &str = \"[Service]\\nEnvironment=LLVM_PROFILE_FILE=x\\n\";\n",
            ),
            (
                "crates/atomos-test-image/src/layer.rs",
                "pub const UNIT: &str = \"[Unit]\\n\\\n    Description=testd\\n\";\n",
            ),
        ];

        /// The files this rule finds in the tree of the row and `files`,
        /// each once, in order; every finding this rule's.
        fn found(files: &[(&str, &str)]) -> Vec<String> {
            let mut tree = Tree::new();
            tree.insert(FORMATS.0, FORMATS.1);
            for (path, text) in files {
                tree.insert(*path, *text);
            }
            let found = (RULE.check)(&tree);
            assert!(
                found.iter().all(|finding| finding.rule == "C-SPELLINGS-1"),
                "{found:?}"
            );
            let mut paths: Vec<String> = found.into_iter().map(|finding| finding.path).collect();
            paths.sort();
            paths.dedup();
            paths
        }

        /// The exceptions and `planted`, C-HARDENING-2's breaker.
        fn beside_the_exceptions(planted: (&str, &str)) -> Vec<String> {
            let mut files = EXCEPTIONS.to_vec();
            files.push(planted);
            found(&files)
        }

        /// Verifies: REQ-CI-6179. Technique: partition (each breaker of
        /// the dropped half: a raw string, a socket, a macro's string, a
        /// source the lexer refuses, a header past a line systemd refuses,
        /// the unit module writing a section by hand, an exception that
        /// writes none, an exception gone). Oracle: the dropped rule's own
        /// breakers (C-HARDENING-2 at the line's tip, 2026-12-30).
        /// Every case the half of C-HARDENING-2 that refused a unit's
        /// section written as a string refused, the owned spellings refuse,
        /// at the same file.
        #[test]
        fn each_case_the_dropped_half_refused_the_owned_spellings_refuse() {
            let alpha = ["crates/atomos-alpha/src/lib.rs".to_owned()];
            assert_eq!(
                beside_the_exceptions((
                    "crates/atomos-alpha/src/lib.rs",
                    "pub const UNIT: &str = r\"\n[Unit]\nDescription=x\n\";\n",
                )),
                alpha
            );
            assert_eq!(
                beside_the_exceptions((
                    "crates/atomos-alpha/src/lib.rs",
                    "pub const UNIT: &str = \"[Socket]\\nListenStream=80\\n\";\n",
                )),
                alpha
            );
            assert_eq!(
                beside_the_exceptions((
                    "crates/atomos-alpha/src/unit.rs",
                    "fn f(when: &str) -> String { format!(\"[Install]\\n\\n  [Timer]  \\n{when}\") }\n",
                )),
                ["crates/atomos-alpha/src/unit.rs".to_owned()]
            );
            assert_eq!(
                beside_the_exceptions((
                    "crates/atomos-alpha/src/lib.rs",
                    "pub const UNIT: &str = \"[Service]",
                )),
                alpha
            );
            assert_eq!(
                beside_the_exceptions((
                    "crates/atomos-alpha/src/lib.rs",
                    "pub const PIECE: &str = \"[Broken\\n[Install]\\n\";\n",
                )),
                alpha
            );
            assert_eq!(
                beside_the_exceptions((
                    "crates/atomos-modules/src/systemd/user.rs",
                    "pub fn f(user: &str) -> String {\n    format!(\"[Service]\\nUser={user}\\n\")\n}\n",
                )),
                ["crates/atomos-modules/src/systemd/user.rs".to_owned()]
            );
            assert_eq!(
                found(&[
                    EXCEPTIONS[0],
                    EXCEPTIONS[1],
                    (
                        "crates/atomos-engine/src/deliver.rs",
                        "pub fn deliver() {}\n#[cfg(test)]\nmod tests { const U: &str = \"[Unit]\"; }\n",
                    ),
                    EXCEPTIONS[3],
                ]),
                ["crates/atomos-engine/src/deliver.rs".to_owned()]
            );
            assert_eq!(
                found(&[EXCEPTIONS[0], EXCEPTIONS[2], EXCEPTIONS[3]]),
                ["crates/atomos-config/src/expectations/unit_files.rs".to_owned()]
            );
        }

        /// Verifies: REQ-CI-6179. Technique: partition (the dropped half's
        /// passer). Oracle: the dropped rule's own passer.
        /// What the dropped half passed -- sections in comments, tests and
        /// prose, the typed form's lines and parts named -- this rule
        /// passes too, but a crate's data, which the dropped half never
        /// read: a unit written there by hand is found.
        #[test]
        fn what_the_dropped_half_passed_passes_but_a_crate_s_data() {
            let mut files = EXCEPTIONS.to_vec();
            files.extend([
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "//! A unit's \"[Service]\\n\" is the unit module's.\n\
                     /// \"[Unit]\\n\"\npub fn f(units: &[Service]) -> &str { \"no [Service] section\" }\n\
                     const A: &str = \"[Network]\\n\";\nconst B: &str = \"[Service\";\n\
                     const C: &str = \"[unit]\";\n\
                     use atomos_unit_file::{UnitFile, command::{prefixes, written}};\n\
                     use atomos_unit_file::statements;\n\
                     use atomos_unit_file::written::{Line, Part, command_line};\n\
                     use atomos_unit_file::{statements as s, written::{Line as L, Part}};\n\
                     #[cfg(test)]\nmod tests { const U: &str = \"[Unit]\\n\"; }\n",
                ),
                (
                    "crates/atomos-alpha/tests/unit.rs",
                    "const U: &str = \"[Unit]\\nDescription=x\\n\";\n",
                ),
                ("crates/atomos-alpha/data/a.service", "[Unit]\nDescription=x\n"),
            ]);
            assert_eq!(
                found(&files),
                ["crates/atomos-alpha/data/a.service".to_owned()]
            );
        }
    }
}
