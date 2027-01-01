// SPDX-License-Identifier: Apache-2.0

//! §12d, the journal's readers: a line of a program that ends is found by
//! its writer, never by a unit it can lose (decision 0256 §1, "Stated
//! openly: the last entries of a program that ends").
//!
//! journald attributes a datagram -- the native protocol or syslog's -- to
//! its unit by reading its sender's `/proc` when it takes the datagram from
//! its socket, not when it was sent. A sender that has ended by then leaves
//! the entry without `_SYSTEMD_UNIT`, `_SYSTEMD_INVOCATION_ID` and
//! `_SYSTEMD_CGROUP`; what came with the datagram stays: `_PID`, `_UID`,
//! `_GID` from the socket's credentials, and `SYSLOG_IDENTIFIER` and
//! `MESSAGE` from the sender's own text. A loaded machine makes journald
//! late by chance: of 200 transient units whose one process sent one entry
//! and ended, 19 entries came without their unit (systemd 257.13, measured
//! for the decision), and the real `systemd-pstore.service`, run while
//! journald was held, left its one entry under no unit (the journal
//! readers' sweep of 2026-12-26). A read that selects such a program's
//! lines by its unit -- `journalctl -u`, `--unit=`, `_SYSTEMD_UNIT=` --
//! misses a line said just before the program ended: a claim that waits
//! for one fails at its bound, and one that says no such line was said
//! holds while it was.
//!
//! A run's invocation is lost the same way, by the stream too: a stream
//! journald takes up only once its run has ended -- the last lines a
//! program wrote just before it ended, while journald was busy -- keeps its
//! unit and carries no invocation, or the unit's next run's: the link PID 1
//! keeps for the unit's run (`/run/systemd/units/invocation:<unit>`) is gone
//! once the run has ended and names the next run once that has begun. With
//! journald held, three runs of the journal's retention were read by their
//! invocation none, by their unit after a cursor every one (measurement
//! 0523), and the clock's QEMU test that read its retention's run so was
//! red twice on develop (bac338b08a0). Whether the later lines of a stream
//! taken up while the run lasted keep its invocation once it has ended was
//! not measured, and no reader may count on it. A read that selects a run by its
//! invocation -- `_SYSTEMD_INVOCATION_ID=`, or a line's field looked up by
//! the name alone -- is the second thing the rule finds, wherever it is,
//! since no text tells it that a run goes on: a run that ends is read by
//! its unit after a cursor taken before its start, its lines said by
//! datagram by its identifier; a run that goes on by its unit and its main
//! process (`_PID=`), which journald takes from its sender's own
//! credentials, never from a link a run's end takes away.
//!
//! [`RULE`]: in every Rust file of the crates -- their code and their
//! tests, the fixtures and golden files aside -- and of the fuzz targets, a
//! string that selects one of [`SHORT_LIVED`]'s units by the unit:
//!
//! - a literal, of text or of bytes, that holds `_SYSTEMD_UNIT=<unit>`,
//!   `--unit=<unit>`, `--unit <unit>` or `-u <unit>`, the unit with
//!   `.service` or without it, as journalctl takes it, and quoted for the
//!   shell or not -- but not where the option is one of a program that takes
//!   a user or makes a unit ([`NOT_READERS`]: `sudo -u`, `systemd-run
//!   --unit=`), nor where the same text reads the program's identifier as an
//!   alternative joined by `+`;
//! - the same in a format string of a macro, `format!("--unit={UNIT}")`,
//!   where its arguments -- inline, positional or named -- are literals, or
//!   constants of `&str` the rule finds: of the file itself, imported by a
//!   `use` (a glob's too), or named by their path, in a crate of the
//!   workspace;
//! - two neighbouring elements of an array, of a call's or a macro's
//!   arguments, or two calls of `arg` in a chain, the first `--unit` or
//!   `-u`, the second the unit, a literal or such a constant;
//! - and any unit at all where a list of `journalctl`'s words ends in
//!   `--unit` or `-u`: the unit is given after the list, at run time
//!   (`argv.push(unit)`), so the rule cannot say it is no program that ends
//!   -- the reader of the hardware's unit read so, and missed its reader's
//!   last line (pin 2 of train V, 2026-12-26). Such a read takes a cursor
//!   before the program is started and reads its writer's lines of no unit
//!   beside the unit's, as the test daemon's `journal::said_since` does.
//!
//! And in the same files a string that selects a run by its invocation
//! ([`ENDED`]): a literal, of text or of bytes, or a format string written
//! out as above, that holds `_SYSTEMD_INVOCATION_ID=` where no other
//! field's name goes on before it (`OBJECT_SYSTEMD_INVOCATION_ID=` is
//! another field), or is the field's name alone; that holds journalctl's
//! `--invocation`, which matches that field, as a word of its own or with
//! its value, or its `-I` as a word after `journalctl`; and such an option
//! as an element of a list that holds `journalctl` (the power service's
//! test read its stopped run by `--invocation=`, the reader the rule's
//! first sweep found beside the five of the field).
//!
//! Each finding is at the literal, or the element, and says what the read
//! cannot see and what to read instead: the identifier the program says its
//! lines under (`SYSLOG_IDENTIFIER=`), which comes with the datagram, and
//! `journalctl --sync` before a read made once. A file the rule cannot read
//! is a finding (fail closed). Attributes are not read: a doc comment, an
//! expectation's reason.
//!
//! What it cannot see, said, which review holds: the invocation's field
//! matched in a read's JSON (a `grep` of `"_SYSTEMD_INVOCATION_ID":`, a
//! serde field's `rename`, which is an attribute), `-I` joined with other
//! short options (`-bI`); a unit's name or the invocation's field made at
//! run time (read from a file, joined by `+` or `push_str`), a constant
//! re-exported under another path, declared inside a function, or reached
//! by `crate::`, `self::` or `super::` from a test target's file; a script
//! outside Rust (a fixture, a shell file); and a program that ends and is
//! not on the list -- the list is the programs known to say their lines by
//! datagram and end, atomos-journal's `ending::ENDING`, to which a test
//! holds [`SHORT_LIVED`]; a program of atomos-journal's says its entries
//! without fields of their own by its stream from when it tells systemd it
//! stops, as its last words do (`notify::last_words`, the one way
//! C-JOURNAL-2 leaves), and keeps their unit, as the stream's unit is known
//! when it is opened.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use proc_macro2::{TokenStream, TokenTree};
use syn::parse::Parser as _;
use syn::spanned::Spanned as _;
use syn::visit::{self, Visit};

use crate::syntax::{self, is_rust, within_crate};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The id of the rule (decision 0279), of §12d.
const ID: &str = "C-JOURNAL-1";

/// The crates the rule reads, every one, and the fuzz targets.
const PLACES: &[&str] = &["crates/", "fuzz/targets/"];

/// The rule's own source, whose cases write what it finds.
const ITSELF: &str = "crates/atomos-conformance/src/journal_readers.rs";

/// A program that ends, and says its lines by a datagram: its unit, the
/// identifier its lines are said under, and why it ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ShortLived {
    /// The unit, as systemd names it.
    pub(crate) unit: &'static str,
    /// The identifier its lines carry, `SYSLOG_IDENTIFIER`.
    pub(crate) identifier: &'static str,
    /// Why it ends, as a finding says it.
    pub(crate) ends: &'static str,
}

/// Every program the rule knows to end while its last datagram may not be
/// read yet.
pub(crate) const SHORT_LIVED: &[ShortLived] = &[
    // systemd's own oneshot, early in every boot: it moves what pstore
    // kept of a crash to /var/lib/systemd/pstore and says so by the
    // native protocol as it ends (the crash record's reader, 3bcb06fcb9).
    ShortLived {
        unit: "systemd-pstore.service",
        identifier: "systemd-pstore",
        ends: "is a oneshot early in the boot that says its lines by datagram as it ends",
    },
    // OpenSSH's process of one connection logs by syslog's socket, and
    // ends as the connection closes: a refusal's line can come after the
    // client saw the refusal, under no unit.
    ShortLived {
        unit: "ssh.service",
        identifier: "sshd-session",
        ends: "is one connection's process, which says its lines by syslog's datagram and \
               ends as the connection closes",
    },
    // The scan service is started by its socket and ends when idle; it
    // says its lines natively, during a request (decision 0224).
    ShortLived {
        unit: "atomos-scand.service",
        identifier: "atomos-scand",
        ends: "is started by its socket and ends when idle, and says its lines by datagram",
    },
];

/// What selects a unit in a string: the field, and journalctl's options.
const SELECTORS: [&str; 4] = ["_SYSTEMD_UNIT=", "--unit=", "--unit ", "-u"];

/// The field journald names a line's run in.
const INVOCATION: &str = "_SYSTEMD_INVOCATION_ID";

/// journalctl's options that select a run by its invocation, which it
/// matches as `_SYSTEMD_INVOCATION_ID` (journalctl(1), systemd 257): the
/// long one, and its short one, which another program's `-I` is too.
const INVOCATION_OPTIONS: [&str; 2] = ["--invocation", "-I"];

/// Whether `character` bounds an option's word: the text's edge, a space or
/// a quote around it, or what the shell or a list sets before it.
fn bounds_a_word(character: Option<char>) -> bool {
    character.is_none_or(|character| character.is_whitespace() || "\"'([{,".contains(character))
}

/// Whether `text` selects lines by their run's invocation: the field as
/// journalctl matches it, `_SYSTEMD_INVOCATION_ID=`, begun where no other
/// field's name goes on before it (`OBJECT_SYSTEMD_INVOCATION_ID=` is
/// another field); the field's name alone, a line's field looked up by it;
/// journalctl's `--invocation`, a word of its own or with its value; and
/// `-I`, a word of its own after `journalctl` in the same text.
fn by_invocation(text: &str) -> bool {
    let field = text == INVOCATION
        || text.match_indices(INVOCATION).any(|(at, _)| {
            text[at + INVOCATION.len()..].starts_with('=')
                && text[..at]
                    .chars()
                    .next_back()
                    .is_none_or(|character| !character.is_ascii_alphanumeric() && character != '_')
        });
    field
        || INVOCATION_OPTIONS.iter().any(|option| {
            text.match_indices(option).any(|(at, _)| {
                let after = text[at + option.len()..].chars().next();
                bounds_a_word(text[..at].chars().next_back())
                    && (bounds_a_word(after) || (*option == "--invocation" && after == Some('=')))
                    && (*option == "--invocation" || text[..at].contains("journalctl"))
            })
        })
}

/// What a finding of a selection by the run's invocation says.
const ENDED: &str = "selects a run's lines by its invocation: a program's last lines on its \
                     stream, which journald takes up only once the run has ended, carry its unit \
                     and no invocation or the next run's, and a datagram's carries neither \
                     (decision 0256 \u{a7}1, measurement 0523); read a run that ends by its \
                     unit after a cursor taken before its start (_SYSTEMD_UNIT= and \
                     --after-cursor=), its lines said by datagram by its identifier \
                     (SYSLOG_IDENTIFIER=), and a run that goes on by its unit and its main \
                     process (_PID=); journalctl's --invocation and -I select by the same field";

/// The programs whose `-u` or `--unit` names no unit to read: a user to
/// run as (runuser(1), sudo(8), doas(1), su(1)), whose processes to name
/// (pgrep(1), pkill(1), ps(1)), a variable to unset (env(1)), or the unit
/// a transient command is to run in (systemd-run(1)).
const NOT_READERS: [&str; 9] = [
    "runuser",
    "sudo",
    "doas",
    "su",
    "pgrep",
    "pkill",
    "ps",
    "env",
    "systemd-run",
];

/// Whether `word`, a program's name or path, is one of [`NOT_READERS`].
fn not_a_reader(word: &str) -> bool {
    let name = word.rsplit('/').next().unwrap_or(word);
    NOT_READERS.contains(&name)
}

/// The program whose option is at the end of `before`, the words of a
/// command up to an option: the nearest word that is no option, as far as
/// the rule tells -- an option's own value, `cat` of `-o cat`, is taken for
/// it too, and is no program of [`NOT_READERS`].
fn program_before(before: &str) -> Option<&str> {
    before
        .split_whitespace()
        .rev()
        .map(|word| word.trim_matches(|c: char| "\"'([{,".contains(c)))
        .find(|word| !word.is_empty() && !word.starts_with('-'))
}

/// The options that take the unit as the next word of a list.
const OPTIONS: [&str; 2] = ["--unit", "-u"];

/// What a unit's name in a placeholder the rule cannot resolve reads as:
/// no character of a unit's name, so that nothing it stands for is taken
/// for one.
const UNRESOLVED: char = '\u{1}';

/// Whether `character` may be part of a unit's name (systemd.unit(5)).
fn of_a_unit(character: char) -> bool {
    character.is_ascii_alphanumeric() || ":-_.\\@".contains(character)
}

/// The listed program that `name`, a whole unit's name as journalctl takes
/// it -- `ssh.service` or `ssh` --, is the unit of.
fn named(name: &str) -> Option<&'static ShortLived> {
    SHORT_LIVED
        .iter()
        .find(|program| program.unit == name || program.unit.strip_suffix(".service") == Some(name))
}

/// The listed program whose unit `text` selects by one of [`SELECTORS`],
/// where it selects one.
fn selected(text: &str) -> Option<&'static ShortLived> {
    for selector in SELECTORS {
        for (at, _) in text.match_indices(selector) {
            let before = text[..at].chars().next_back();
            let bounded = match selector {
                "_SYSTEMD_UNIT=" => before
                    .is_none_or(|character| !character.is_ascii_alphanumeric() && character != '_'),
                "-u" => before.is_none_or(|character| {
                    character.is_whitespace() || "\"'([{,=".contains(character)
                }),
                _ => before
                    .is_none_or(|character| !character.is_ascii_alphanumeric() && character != '-'),
            };
            if !bounded
                || (selector != "_SYSTEMD_UNIT="
                    && program_before(&text[..at]).is_some_and(not_a_reader))
            {
                continue;
            }
            let rest = &text[at + selector.len()..];
            // `-u UNIT` and `-uUNIT` alike, as getopt reads a short option.
            let rest = match selector {
                "-u" => rest.strip_prefix(' ').unwrap_or(rest),
                _ => rest,
            };
            // A unit quoted for the shell, `-u 'ssh.service'`, is the unit.
            let rest = rest.strip_prefix(['\'', '"']).unwrap_or(rest);
            let end = rest.find(|c: char| !of_a_unit(c)).unwrap_or(rest.len());
            if let Some(program) = named(&rest[..end])
                && !or_by_its_identifier(text, program)
            {
                return Some(program);
            }
        }
    }
    None
}

/// Whether `text` reads `program`'s lines by its identifier too, as an
/// alternative journalctl joins by `+` (journalctl(1)), in a group of its
/// own with no unit asked beside it: a line that lost its unit is then read
/// by the identifier it came with.
fn or_by_its_identifier(text: &str, program: &ShortLived) -> bool {
    let identifier = format!("SYSLOG_IDENTIFIER={}", program.identifier);
    let words: Vec<&str> = text.split_whitespace().collect();
    // A group of journalctl's matches, between `+`, is the conjunction of
    // its matches (journalctl(1)): the identifier read alone in one of its
    // own, no unit beside it, finds the line that lost its unit.
    words.contains(&"+")
        && words.split(|word| *word == "+").any(|group| {
            group
                .iter()
                .any(|word| word.trim_matches(|c: char| "\"'".contains(c)) == identifier)
                && !group.iter().any(|word| {
                    word.contains("_SYSTEMD_UNIT=")
                        || word.starts_with("--unit")
                        || word.starts_with("-u")
                })
        })
}

/// What a finding of a list of `journalctl`'s words that ends in the option
/// says: its unit comes at run time.
const LATER: &str = "ends a list of journalctl's words in the option that selects a unit, its \
                     unit given after the list at run time: the rule cannot say it is no program \
                     that ends, whose line said just before it ended has no _SYSTEMD_UNIT, and \
                     this read misses it (decision 0256 \u{a7}1); read after a cursor taken \
                     before the program started, and the lines of no unit by their writer beside \
                     the unit's, as atomos-testd's journal::said_since reads them";

/// What a finding of `program` says.
fn message(program: &ShortLived) -> String {
    format!(
        "selects {unit}'s lines by its unit: its program, {identifier}, {ends}; journald reads \
         a datagram's unit from its sender's /proc, so a line said just before the program \
         ended has no _SYSTEMD_UNIT and this read misses it (decision 0256 \u{a7}1); read \
         SYSLOG_IDENTIFIER={identifier}, with `journalctl --sync` before a read made once",
        unit = program.unit,
        identifier = program.identifier,
        ends = program.ends
    )
}

/// The constants of `&str` a file declares at its top, by their names.
type Constants = BTreeMap<String, String>;

/// The top-level constants of `file` whose value is a string literal.
fn constants(file: &syn::File) -> Constants {
    file.items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Const(constant) => match &*constant.expr {
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(text),
                    ..
                }) => Some((constant.ident.to_string(), text.value())),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

/// What a file's `use` items bring in: each name it binds, with the path it
/// stands for, and the paths of its globs.
#[derive(Debug, Default)]
struct Imports {
    /// A name, and the path it was imported by.
    named: BTreeMap<String, Vec<String>>,
    /// The paths whose every item was imported (`::*`).
    globs: Vec<Vec<String>>,
}

impl Imports {
    /// The imports of `file`'s top-level `use` items.
    fn of(file: &syn::File) -> Self {
        let mut imports = Self::default();
        for item in &file.items {
            if let syn::Item::Use(used) = item {
                imports.add(&mut Vec::new(), &used.tree);
            }
        }
        imports
    }

    /// The names `tree` binds below `prefix`.
    fn add(&mut self, prefix: &mut Vec<String>, tree: &syn::UseTree) {
        match tree {
            syn::UseTree::Path(path) => {
                prefix.push(syntax::unraw(&path.ident));
                self.add(prefix, &path.tree);
                prefix.pop();
            }
            syn::UseTree::Name(name) => {
                let mut full = prefix.clone();
                full.push(syntax::unraw(&name.ident));
                self.named.insert(syntax::unraw(&name.ident), full);
            }
            syn::UseTree::Rename(rename) => {
                let mut full = prefix.clone();
                full.push(syntax::unraw(&rename.ident));
                self.named.insert(syntax::unraw(&rename.rename), full);
            }
            syn::UseTree::Glob(_) => self.globs.push(prefix.clone()),
            syn::UseTree::Group(group) => {
                for each in &group.items {
                    self.add(prefix, each);
                }
            }
        }
    }
}

/// Where a file's module lies in its crate: the directory of the crate's
/// `src/`, and the module's path below its root -- none for a file of no
/// crate's `src/`, whose `crate::`, `self::` and `super::` the rule does not
/// follow.
fn module_of(path: &str) -> Option<(String, Vec<String>)> {
    let rest = path.strip_prefix("crates/")?;
    let (krate, within) = rest.split_once('/')?;
    let below = within.strip_prefix("src/")?.strip_suffix(".rs")?;
    let mut segments: Vec<String> = below.split('/').map(str::to_owned).collect();
    if segments.last().is_some_and(|last| last == "mod")
        || (segments.len() == 1 && (segments[0] == "lib" || segments[0] == "main"))
    {
        segments.pop();
    }
    Some((format!("crates/{krate}/src/"), segments))
}

/// What the rule reads every file by: the tree, and the constants of each
/// file it has parsed, read once.
struct Resolver<'t> {
    /// The tree.
    tree: &'t Tree,
    /// Each file's constants, by its path, once read; none where it is no
    /// file of the tree or cannot be read.
    files: std::cell::RefCell<BTreeMap<String, Option<Rc<Constants>>>>,
}

impl<'t> Resolver<'t> {
    /// A resolver over `tree`.
    fn new(tree: &'t Tree) -> Self {
        Self {
            tree,
            files: std::cell::RefCell::new(BTreeMap::new()),
        }
    }

    /// The constants of the file at `path`.
    fn constants(&self, path: &str) -> Option<Rc<Constants>> {
        if let Some(known) = self.files.borrow().get(path) {
            return known.clone();
        }
        let read = self
            .tree
            .file(path)
            .and_then(|bytes| syntax::read(path, bytes, ID).ok())
            .map(|file| Rc::new(constants(&file)));
        self.files
            .borrow_mut()
            .insert(path.to_owned(), read.clone());
        read
    }

    /// The value of the constant a full path names -- `crate::a::B`,
    /// `atomos_alpha::a::B`, `super::B` -- seen from the file at `from`.
    fn full(&self, from: &str, segments: &[String]) -> Option<String> {
        let (name, modules) = segments.split_last()?;
        let (first, rest) = modules.split_first()?;
        let (source, mut path) = match first.as_str() {
            "crate" | "self" | "super" => {
                let (source, mut own) = module_of(from)?;
                if first == "crate" {
                    own.clear();
                } else if first == "super" {
                    own.pop()?;
                }
                (source, own)
            }
            krate => (
                format!("crates/{}/src/", krate.replace('_', "-")),
                Vec::new(),
            ),
        };
        for segment in rest {
            if segment == "super" {
                path.pop()?;
            } else {
                path.push(segment.clone());
            }
        }
        let candidates = if path.is_empty() {
            vec![format!("{source}lib.rs"), format!("{source}main.rs")]
        } else {
            let joined = path.join("/");
            vec![
                format!("{source}{joined}.rs"),
                format!("{source}{joined}/mod.rs"),
            ]
        };
        candidates
            .iter()
            .find_map(|candidate| self.constants(candidate)?.get(name).cloned())
    }
}

/// One file's reader: what it imports and declares, and what it found.
struct Reader<'r, 't> {
    /// The file's path.
    path: &'r str,
    /// What the file's constants are found by.
    resolver: &'r Resolver<'t>,
    /// The file's own constants.
    own: Rc<Constants>,
    /// What the file imports.
    imports: Imports,
    /// What it found: each place, with its finding's message.
    found: BTreeSet<(usize, usize, String)>,
}

impl Reader<'_, '_> {
    /// The value of the constant `path` names, where the rule finds it.
    fn constant(&self, path: &syn::Path) -> Option<String> {
        let segments: Vec<String> = path
            .segments
            .iter()
            .map(|segment| syntax::unraw(&segment.ident))
            .collect();
        let (first, rest) = segments.split_first()?;
        if rest.is_empty() {
            if let Some(value) = self.own.get(first) {
                return Some(value.clone());
            }
            if let Some(full) = self.imports.named.get(first) {
                return self.resolver.full(self.path, full);
            }
            return self.imports.globs.iter().find_map(|glob| {
                let mut full = glob.clone();
                full.push(first.clone());
                self.resolver.full(self.path, &full)
            });
        }
        let full: Vec<String> = match self.imports.named.get(first) {
            Some(imported) => imported.iter().chain(rest).cloned().collect(),
            None => segments.clone(),
        };
        self.resolver.full(self.path, &full)
    }

    /// The string `expression` is, where the rule can say: a literal, or a
    /// constant it finds, borrowed or not.
    fn value(&self, expression: &syn::Expr) -> Option<String> {
        match expression {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(text),
                ..
            }) => Some(text.value()),
            syn::Expr::Path(path) if path.qself.is_none() => self.constant(&path.path),
            syn::Expr::Reference(reference) => self.value(&reference.expr),
            syn::Expr::Paren(inner) => self.value(&inner.expr),
            _ => None,
        }
    }

    /// `text` at `span`, as selecting: found where it selects a listed unit,
    /// and where it selects a run by its invocation.
    fn judge(&mut self, text: &str, span: proc_macro2::Span) {
        if let Some(program) = selected(text) {
            let (line, column) = syntax::place(span);
            self.found.insert((line, column, message(program)));
        }
        if by_invocation(text) {
            let (line, column) = syntax::place(span);
            self.found.insert((line, column, ENDED.to_owned()));
        }
    }

    /// Neighbouring elements of a list: an option that takes a unit, then a
    /// listed unit.
    fn neighbours<'a>(&mut self, elements: impl Iterator<Item = &'a syn::Expr>) {
        let elements: Vec<&syn::Expr> = elements.collect();
        for (at, (option, unit)) in elements.iter().zip(elements.iter().skip(1)).enumerate() {
            let before = elements[..at]
                .iter()
                .rev()
                .filter_map(|element| self.value(element))
                .find(|word| !word.starts_with('-'));
            if self
                .value(option)
                .is_some_and(|option| OPTIONS.contains(&option.as_str()))
                && !before.as_deref().is_some_and(not_a_reader)
                && let Some(program) = self.value(unit).as_deref().and_then(named)
            {
                let (line, column) = syntax::place(unit.span());
                self.found.insert((line, column, message(program)));
            }
        }
        // A list of journalctl's words with an option that selects a run by
        // its invocation, the option a word of its own ([`ENDED`]).
        if elements
            .iter()
            .filter_map(|element| self.value(element))
            .any(|word| word.rsplit('/').next() == Some("journalctl"))
        {
            for element in &elements {
                if self
                    .value(element)
                    .is_some_and(|word| INVOCATION_OPTIONS.contains(&word.as_str()))
                {
                    let (line, column) = syntax::place(element.span());
                    self.found.insert((line, column, ENDED.to_owned()));
                }
            }
        }
        // A list of journalctl's words that ends in the option: the unit
        // comes after it, at run time ([`LATER`]).
        if let Some((last, before)) = elements.split_last()
            && self
                .value(last)
                .is_some_and(|option| OPTIONS.contains(&option.as_str()))
            && before
                .iter()
                .filter_map(|element| self.value(element))
                .any(|word| word.rsplit('/').next() == Some("journalctl"))
        {
            let (line, column) = syntax::place(last.span());
            self.found.insert((line, column, LATER.to_owned()));
        }
    }

    /// The program the chain of calls ending at `call` runs, where it begins
    /// with `Command::new(PROGRAM)` and the rule can say what `PROGRAM` is.
    fn commanded(&self, call: &syn::ExprMethodCall) -> Option<String> {
        let mut receiver = &*call.receiver;
        while let syn::Expr::MethodCall(earlier) = receiver {
            receiver = &earlier.receiver;
        }
        let syn::Expr::Call(new) = receiver else {
            return None;
        };
        let syn::Expr::Path(function) = &*new.func else {
            return None;
        };
        if function.path.segments.last()?.ident != "new" {
            return None;
        }
        self.value(new.args.first()?)
    }

    /// A macro's format string `template`, its arguments those that follow
    /// it, written out as far as the rule can resolve them.
    fn formatted(&self, template: &str, arguments: &[&syn::Expr]) -> String {
        let positional: Vec<&&syn::Expr> = arguments
            .iter()
            .filter(|argument| !matches!(argument, syn::Expr::Assign(_)))
            .collect();
        let mut next_positional = 0;
        let mut out = String::new();
        let mut characters = template.chars().peekable();
        while let Some(character) = characters.next() {
            match character {
                '{' if characters.peek() == Some(&'{') => {
                    characters.next();
                    out.push('{');
                }
                '}' if characters.peek() == Some(&'}') => {
                    characters.next();
                    out.push('}');
                }
                '{' => {
                    let mut inside = String::new();
                    for next in characters.by_ref() {
                        if next == '}' {
                            break;
                        }
                        inside.push(next);
                    }
                    let argument = inside.split(':').next().unwrap_or_default().trim();
                    let value = if argument.is_empty() {
                        let at = next_positional;
                        next_positional += 1;
                        positional
                            .get(at)
                            .and_then(|expression| self.value(expression))
                    } else if let Ok(index) = argument.parse::<usize>() {
                        positional
                            .get(index)
                            .and_then(|expression| self.value(expression))
                    } else {
                        self.named_argument(argument, arguments)
                    };
                    match value {
                        Some(value) => out.push_str(&value),
                        None => out.push(UNRESOLVED),
                    }
                }
                other => out.push(other),
            }
        }
        out
    }

    /// The value of the argument `name` of a format: a named argument of
    /// the macro's, else the variable or constant of that name.
    fn named_argument(&self, name: &str, arguments: &[&syn::Expr]) -> Option<String> {
        for argument in arguments {
            if let syn::Expr::Assign(assign) = argument
                && let syn::Expr::Path(left) = &*assign.left
                && left.path.is_ident(name)
            {
                return self.value(&assign.right);
            }
        }
        // What is no identifier -- a placeholder the macro is no format of
        // -- names nothing the rule resolves.
        let ident = syn::parse_str::<syn::Ident>(name).ok()?;
        self.constant(&syn::Path::from(ident))
    }

    /// Every string literal among `tokens`, at any depth, judged as it is
    /// written: a macro whose arguments are no expressions.
    fn literals(&mut self, tokens: TokenStream) {
        for token in tokens {
            match &token {
                TokenTree::Group(group) => self.literals(group.stream()),
                TokenTree::Literal(literal) => {
                    let text = syntax::string_value_of(&token).or_else(|| {
                        syn::parse2::<syn::LitByteStr>(TokenStream::from(token.clone()))
                            .ok()
                            .map(|bytes| String::from_utf8_lossy(&bytes.value()).into_owned())
                    });
                    if let Some(text) = text {
                        self.judge(&text, literal.span());
                    }
                }
                TokenTree::Ident(_) | TokenTree::Punct(_) => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for Reader<'_, '_> {
    fn visit_attribute(&mut self, _attribute: &'ast syn::Attribute) {
        // A doc comment or a reason is no read of the journal.
    }

    fn visit_lit_str(&mut self, literal: &'ast syn::LitStr) {
        self.judge(&literal.value(), literal.span());
    }

    fn visit_lit_byte_str(&mut self, literal: &'ast syn::LitByteStr) {
        // A field matched as bytes, `b"_SYSTEMD_UNIT=..."`, as a reader of
        // the journal's files writes it.
        self.judge(&String::from_utf8_lossy(&literal.value()), literal.span());
    }

    fn visit_expr_array(&mut self, array: &'ast syn::ExprArray) {
        self.neighbours(array.elems.iter());
        visit::visit_expr_array(self, array);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        self.neighbours(call.args.iter());
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.neighbours(call.args.iter());
        // `.arg("-u").arg(UNIT)`: the option, then the unit, a call each --
        // of a command that reads, not `Command::new("sudo")`'s.
        if call.method == "arg"
            && let syn::Expr::MethodCall(earlier) = &*call.receiver
            && earlier.method == "arg"
            && let (Some(option), Some(unit)) = (earlier.args.first(), call.args.first())
            && !self.commanded(earlier).as_deref().is_some_and(not_a_reader)
        {
            self.neighbours([option, unit].into_iter());
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        let parser = syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated;
        let Ok(arguments) = parser.parse2(invoked.tokens.clone()) else {
            self.literals(invoked.tokens.clone());
            return;
        };
        let arguments: Vec<&syn::Expr> = arguments.iter().collect();
        for (index, argument) in arguments.iter().enumerate() {
            if let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(template),
                ..
            }) = argument
                && template.value().contains('{')
            {
                let written = self.formatted(&template.value(), &arguments[index + 1..]);
                self.judge(&written, template.span());
            }
        }
        self.neighbours(arguments.iter().copied());
        for argument in arguments {
            self.visit_expr(argument);
        }
    }
}

/// Whether the rule reads the file at `path`: Rust, neither a fixture nor
/// a golden file, nor the rule's own source.
fn read_by_the_rule(path: &str) -> bool {
    let within = within_crate(path);
    is_rust(path)
        && path != ITSELF
        && !within.starts_with("tests/fixtures/")
        && !within.starts_with("tests/golden/")
}

/// Whether `bytes` may hold a selection the rule finds: an option or a
/// field, as the rule reads them.
fn may_select(bytes: &[u8]) -> bool {
    [
        b"_SYSTEMD_UNIT".as_slice(),
        b"--unit",
        b"-u",
        INVOCATION.as_bytes(),
    ]
    .iter()
    .any(|needle| syntax::holds(bytes, needle))
}

/// Every selection of a listed unit by its unit in the crates and the fuzz
/// targets.
fn check(tree: &Tree) -> Vec<Finding> {
    let resolver = Resolver::new(tree);
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        if !read_by_the_rule(path) || !may_select(bytes) {
            continue;
        }
        let file = match syntax::read(path, bytes, ID) {
            Ok(file) => file,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let mut reader = Reader {
            path,
            resolver: &resolver,
            own: Rc::new(constants(&file)),
            imports: Imports::of(&file),
            found: BTreeSet::new(),
        };
        reader.visit_file(&file);
        findings.extend(
            reader
                .found
                .into_iter()
                .map(|(line, column, message)| Finding {
                    path: path.to_owned(),
                    line,
                    column,
                    rule: ID,
                    message,
                }),
        );
    }
    findings
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a read of the journal finds a program that ends by the identifier it says its \
            lines under, never by a unit journald may not have read for them, and a run never \
            by its invocation, which a stream journald takes up once the run has ended does not \
            carry",
    verifies: &[],
    // A construction (decision 0279): the identifier, which comes with the
    // datagram, is the way to the lines of a program that ends, and this
    // holds the reads to it.
    class: Class::Construction,
    set: Set::Lint,
    // A format's constant is found in the file that declares it: a finding
    // rests on another file.
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "each listed unit selected by the field, by --unit= and by -u, in a test",
            files: &[(
                "crates/atomos-alpha/tests/read.rs",
                "fn f() {\n    \
                 let pstore = \"_SYSTEMD_UNIT=systemd-pstore.service\";\n    \
                 let refused = \"journalctl -b -o cat -u ssh.service\";\n    \
                 let scanned = \"journalctl --unit=atomos-scand\";\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/tests/read.rs",
                    line: 2,
                    says: "selects systemd-pstore.service's lines by its unit",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/read.rs",
                    line: 3,
                    says: "selects ssh.service's lines by its unit",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/read.rs",
                    line: 4,
                    says: "selects atomos-scand.service's lines by its unit",
                },
            ]),
        },
        Breaker {
            name: "a format whose constant is the unit, of the file, imported and by its path",
            files: &[
                (
                    "crates/atomos-beta/src/schema.rs",
                    "pub const SCAN: &str = \"atomos-scand.service\";\n",
                ),
                (
                    "crates/atomos-alpha/tests/scan.rs",
                    "use atomos_beta::schema::SCAN;\n\
                     const SSH: &str = \"ssh.service\";\n\
                     fn f() {\n    \
                     let one = format!(\"_SYSTEMD_UNIT={SCAN}\");\n    \
                     let two = format!(\"--unit={}\", SSH);\n    \
                     let three = format!(\"-u {unit} -b\", unit = atomos_beta::schema::SCAN);\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/tests/scan.rs",
                    line: 4,
                    says: "selects atomos-scand.service's lines by its unit",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/scan.rs",
                    line: 5,
                    says: "selects ssh.service's lines by its unit",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/scan.rs",
                    line: 6,
                    says: "selects atomos-scand.service's lines by its unit",
                },
            ]),
        },
        Breaker {
            name: "the option and the unit as neighbouring words of an array, a macro and a chain",
            files: &[(
                "crates/atomos-alpha/src/read.rs",
                "const UNIT: &str = \"systemd-pstore.service\";\n\
                 fn f() {\n    \
                 let words = [\"journalctl\", \"-u\", \"ssh.service\"];\n    \
                 let more = vec![\"--unit\", UNIT];\n    \
                 Command::new(\"journalctl\").arg(\"-u\").arg(\"atomos-scand.service\");\n    \
                 (journal)().arg(\"-u\").arg(\"ssh.service\");\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/read.rs",
                    line: 3,
                    says: "selects ssh.service's lines by its unit",
                },
                Expected {
                    path: "crates/atomos-alpha/src/read.rs",
                    line: 4,
                    says: "selects systemd-pstore.service's lines by its unit",
                },
                Expected {
                    path: "crates/atomos-alpha/src/read.rs",
                    line: 5,
                    says: "selects atomos-scand.service's lines by its unit",
                },
                Expected {
                    path: "crates/atomos-alpha/src/read.rs",
                    line: 6,
                    says: "selects ssh.service's lines by its unit",
                },
            ]),
        },
        Breaker {
            name: "a list of journalctl's words that ends in the option, its unit pushed after",
            files: &[(
                "crates/atomos-alpha/src/later.rs",
                "fn f(unit: &str) {\n    \
                 let mut argv = vec![\"journalctl\", \"--boot\", \"--output=cat\", \"--unit\"];\n    \
                 argv.push(unit);\n    \
                 let asked = [\"/usr/bin/journalctl\", \"-u\"];\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/later.rs",
                    line: 2,
                    says: "ends a list of journalctl's words in the option that selects a unit, its unit given after",
                },
                Expected {
                    path: "crates/atomos-alpha/src/later.rs",
                    line: 4,
                    says: "ends a list of journalctl's words in the option that selects a unit, its unit given after",
                },
            ]),
        },
        Breaker {
            name: "a file of the crates that does not parse",
            files: &[("crates/atomos-alpha/src/broken.rs", "fn f( { \"-u x\" }")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/broken.rs",
                line: 0,
                says: "is no Rust the rule can read (line 1, column 5",
            }]),
        },
        Breaker {
            name: "a unit quoted for the shell, a field of bytes, and the unit and the \
                   identifier both asked",
            files: &[(
                "crates/atomos-alpha/src/quoted.rs",
                "const FIELD: &[u8] = b\"_SYSTEMD_UNIT=systemd-pstore.service\";\n\
                 fn f() {\n    \
                 let one = \"journalctl -u 'ssh.service'\";\n    \
                 let two = \"--unit=\\\"atomos-scand\\\"\";\n    \
                 let three = \"_SYSTEMD_UNIT=ssh.service SYSLOG_IDENTIFIER=sshd-session\";\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/quoted.rs",
                    line: 1,
                    says: "selects systemd-pstore.service's lines by its unit",
                },
                Expected {
                    path: "crates/atomos-alpha/src/quoted.rs",
                    line: 3,
                    says: "selects ssh.service's lines by its unit",
                },
                Expected {
                    path: "crates/atomos-alpha/src/quoted.rs",
                    line: 4,
                    says: "selects atomos-scand.service's lines by its unit",
                },
                Expected {
                    path: "crates/atomos-alpha/src/quoted.rs",
                    line: 5,
                    says: "selects ssh.service's lines by its unit",
                },
            ]),
        },
        Breaker {
            name: "a run selected by its invocation: in a script, a format, a field of bytes, \
                   a list's word, the field's name alone and journalctl's options",
            files: &[(
                "crates/atomos-alpha/src/run.rs",
                "const RUN: &str = \"--quiet --output=cat \\\"_SYSTEMD_INVOCATION_ID=$run\\\"\";\n\
                 fn f(run: &str) {\n    \
                 let one = format!(\"_SYSTEMD_INVOCATION_ID={run}\");\n    \
                 let two = b\"_SYSTEMD_INVOCATION_ID=0123\";\n    \
                 let three = entry.get(\"_SYSTEMD_INVOCATION_ID\");\n    \
                 let four = [\"journalctl\", \"-p\", \"err\", \"_SYSTEMD_INVOCATION_ID=0123\"];\n    \
                 let five = \"journalctl -b -u x.service --invocation=0123\";\n    \
                 let six = [\"journalctl\", \"-u\", unit, \"-I\"];\n    \
                 let seven = \"journalctl -I -o cat\";\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/run.rs",
                    line: 1,
                    says: "selects a run's lines by its invocation: a program's last lines on its stream, which journald takes up only once the run has ended, carry its unit and no",
                },
                Expected {
                    path: "crates/atomos-alpha/src/run.rs",
                    line: 3,
                    says: "selects a run's lines by its invocation: a program's last lines on its stream, which journald takes up only once the run has ended, carry its unit and no",
                },
                Expected {
                    path: "crates/atomos-alpha/src/run.rs",
                    line: 4,
                    says: "selects a run's lines by its invocation: a program's last lines on its stream, which journald takes up only once the run has ended, carry its unit and no",
                },
                Expected {
                    path: "crates/atomos-alpha/src/run.rs",
                    line: 5,
                    says: "selects a run's lines by its invocation: a program's last lines on its stream, which journald takes up only once the run has ended, carry its unit and no",
                },
                Expected {
                    path: "crates/atomos-alpha/src/run.rs",
                    line: 6,
                    says: "selects a run's lines by its invocation: a program's last lines on its stream, which journald takes up only once the run has ended, carry its unit and no",
                },
                Expected {
                    path: "crates/atomos-alpha/src/run.rs",
                    line: 7,
                    says: "selects a run's lines by its invocation: a program's last lines on its stream, which journald takes up only once the run has ended, carry its unit and no",
                },
                Expected {
                    path: "crates/atomos-alpha/src/run.rs",
                    line: 8,
                    says: "selects a run's lines by its invocation: a program's last lines on its stream, which journald takes up only once the run has ended, carry its unit and no",
                },
                Expected {
                    path: "crates/atomos-alpha/src/run.rs",
                    line: 9,
                    says: "selects a run's lines by its invocation: a program's last lines on its stream, which journald takes up only once the run has ended, carry its unit and no",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "reads by the identifier, another unit, a unit not selected, a doc comment, a \
               constant of another value, another field of a run, another program's -I and a \
               fixture",
        files: &[
            (
                "crates/atomos-alpha/tests/read.rs",
                "/// Read once by `journalctl -u ssh.service`, which this rule refuses.\n\
                 const UNIT: &str = \"atomos-dyndns.service\";\n\
                 fn f() {\n    \
                 let one = \"journalctl --sync && journalctl -b SYSLOG_IDENTIFIER=sshd-session\";\n    \
                 let two = \"_SYSTEMD_UNIT=sshd.service OBJECT_SYSTEMD_UNIT=ssh.service\";\n    \
                 let three = \"systemctl status ssh.service\";\n    \
                 let four = format!(\"--unit={UNIT}\");\n    \
                 let five = [\"sort\", \"-u\", \"ssh.services\"];\n    \
                 let six = \"--unit=ssh-agent.service -u ssh.socket\";\n    \
                 let seven = format!(\"-u {}\", other());\n    \
                 let eight = [\"sort\", \"-u\"];\n    \
                 let nine = [\"journalctl\", \"--unit\", unit, \"--boot\"];\n    \
                 let ten = \"OBJECT_SYSTEMD_INVOCATION_ID=0123 INVOCATION_ID=0123 _PID=1\";\n    \
                 let eleven = \"--output-fields=MESSAGE,_SYSTEMD_INVOCATION_ID,_SYSTEMD_UNIT\";\n    \
                 let twelve = \"curl -I https://example.org -o x --invocations\";\n    \
                 let thirteen = [\"grep\", \"-I\", \"x\"];\n}\n",
            ),
            (
                "crates/atomos-alpha/src/user.rs",
                "fn f() {\n    \
                 let one = \"sudo -n -u atomos-scand id\";\n    \
                 let two = [\"/usr/sbin/runuser\", \"-u\", \"atomos-scand\", \"--\", \"id\"];\n    \
                 Command::new(\"sudo\").arg(\"-u\").arg(\"atomos-scand\");\n    \
                 let three = \"systemd-run --unit=atomos-scand.service true\";\n    \
                 let four = \"journalctl _SYSTEMD_UNIT=ssh.service + SYSLOG_IDENTIFIER=sshd-session\";\n}\n",
            ),
            (
                "crates/atomos-alpha/tests/fixtures/read.rs",
                "fn f() { let _ = \"-u ssh.service\"; }",
            ),
            (
                "crates/atomos-alpha/tests/read.sh",
                "journalctl -u ssh.service\n",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::{RULE, SHORT_LIVED, message, selected};

    /// What a finding of the listed program of `unit` says.
    fn program(unit: &str) -> String {
        message(
            SHORT_LIVED
                .iter()
                .find(|program| program.unit == unit)
                .expect("a listed unit"),
        )
    }

    /// The oracle of the list: atomos-journal's, which the test daemon
    /// weighs a claim's lines of no unit by -- a program known to end in
    /// one and not the other would be refused here and weighed nothing
    /// there, or the other way round.
    #[test]
    fn the_rule_s_programs_are_the_ones_atomos_journal_lists() {
        assert_eq!(
            SHORT_LIVED
                .iter()
                .map(|program| (program.unit, program.identifier))
                .collect::<Vec<_>>(),
            atomos_journal::ending::ENDING
                .iter()
                .map(|ending| (ending.unit, ending.identifier))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn what_it_finds_says_where_what_the_read_cannot_see_and_what_to_read() {
        let found = (RULE.check)(&RULE.breakers.all()[0].tree());
        assert_eq!(
            found.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                "crates/atomos-alpha/tests/read.rs:2:18: selects systemd-pstore.service's lines \
                 by its unit: its program, systemd-pstore, is a oneshot early in the boot that \
                 says its lines by datagram as it ends; journald reads a datagram's unit from its \
                 sender's /proc, so a line said just before the program ended has no \
                 _SYSTEMD_UNIT and this read misses it (decision 0256 \u{a7}1); read \
                 SYSLOG_IDENTIFIER=systemd-pstore, with `journalctl --sync` before a read made \
                 once (C-JOURNAL-1)",
                "crates/atomos-alpha/tests/read.rs:3:19: selects ssh.service's lines by its \
                 unit: its program, sshd-session, is one connection's process, which says its \
                 lines by syslog's datagram and ends as the connection closes; journald reads a \
                 datagram's unit from its sender's /proc, so a line said just before the program \
                 ended has no _SYSTEMD_UNIT and this read misses it (decision 0256 \u{a7}1); read \
                 SYSLOG_IDENTIFIER=sshd-session, with `journalctl --sync` before a read made once \
                 (C-JOURNAL-1)",
                "crates/atomos-alpha/tests/read.rs:4:19: selects atomos-scand.service's lines by \
                 its unit: its program, atomos-scand, is started by its socket and ends when \
                 idle, and says its lines by datagram; journald reads a datagram's unit from its \
                 sender's /proc, so a line said just before the program ended has no \
                 _SYSTEMD_UNIT and this read misses it (decision 0256 \u{a7}1); read \
                 SYSLOG_IDENTIFIER=atomos-scand, with `journalctl --sync` before a read made \
                 once (C-JOURNAL-1)",
            ]
        );
    }

    #[test]
    fn each_selection_of_a_breaker_is_found_at_its_place_with_its_program() {
        let at = |index: usize| {
            (RULE.check)(&RULE.breakers.all()[index].tree())
                .into_iter()
                .map(|finding| (finding.path, finding.line, finding.column, finding.message))
                .collect::<Vec<_>>()
        };
        let scan = "crates/atomos-alpha/tests/scan.rs".to_owned();
        assert_eq!(
            at(1),
            [
                (scan.clone(), 4, 23, program("atomos-scand.service")),
                (scan.clone(), 5, 23, program("ssh.service")),
                (scan, 6, 25, program("atomos-scand.service")),
            ]
        );
        let read = "crates/atomos-alpha/src/read.rs".to_owned();
        assert_eq!(
            at(2),
            [
                (read.clone(), 3, 38, program("ssh.service")),
                (read.clone(), 4, 31, program("systemd-pstore.service")),
                (read.clone(), 5, 46, program("atomos-scand.service")),
                // A chain begun by no `Command::new` of a name the rule
                // reads: a reader as far as it can say.
                (read, 6, 31, program("ssh.service")),
            ]
        );
        // A list of journalctl's words that ends in the option, at the
        // option.
        let later = "crates/atomos-alpha/src/later.rs".to_owned();
        assert_eq!(
            at(3),
            [
                (later.clone(), 2, 65, super::LATER.to_owned()),
                (later, 4, 41, super::LATER.to_owned()),
            ]
        );
        // A file it cannot read is found as a whole.
        let unread = at(4);
        assert_eq!(
            unread
                .iter()
                .map(|(path, line, column, _)| (path.as_str(), *line, *column))
                .collect::<Vec<_>>(),
            [("crates/atomos-alpha/src/broken.rs", 0, 0)]
        );
        let quoted = "crates/atomos-alpha/src/quoted.rs".to_owned();
        assert_eq!(
            at(5),
            [
                (quoted.clone(), 1, 22, program("systemd-pstore.service")),
                (quoted.clone(), 3, 15, program("ssh.service")),
                (quoted.clone(), 4, 15, program("atomos-scand.service")),
                (quoted, 5, 17, program("ssh.service")),
            ]
        );
    }

    #[test]
    fn a_run_selected_by_its_invocation_is_found_wherever_it_is_said() {
        let ended = super::ENDED.to_owned();
        assert_eq!(
            (RULE.check)(&RULE.breakers.all()[6].tree())
                .into_iter()
                .map(|finding| (finding.path, finding.line, finding.column, finding.message))
                .collect::<Vec<_>>(),
            [
                (1, 19),
                (3, 23),
                (4, 15),
                (5, 27),
                (6, 44),
                (7, 16),
                (8, 42),
                (9, 17)
            ]
            .map(|(line, column)| (
                "crates/atomos-alpha/src/run.rs".to_owned(),
                line,
                column,
                ended.clone()
            ))
        );
    }

    #[test]
    fn the_field_selects_a_run_where_journalctl_matches_it_or_a_line_is_looked_up_by_it() {
        for text in [
            "_SYSTEMD_INVOCATION_ID=0123",
            "journalctl -p err \"_SYSTEMD_INVOCATION_ID=$run\"",
            "x _SYSTEMD_INVOCATION_ID=",
            "_SYSTEMD_INVOCATION_ID",
            "journalctl -u x.service --invocation=0123",
            "journalctl --invocation 0123",
            "--invocation=-1",
            "journalctl -b -I",
            "'/usr/bin/journalctl' '-I'",
        ] {
            assert!(super::by_invocation(text), "{text}");
        }
        for text in [
            "OBJECT_SYSTEMD_INVOCATION_ID=0123",
            "X__SYSTEMD_INVOCATION_ID=0123",
            "INVOCATION_ID=0123",
            "_SYSTEMD_INVOCATION_IDS=1",
            "--output-fields=MESSAGE,_SYSTEMD_INVOCATION_ID,_PID",
            "_SYSTEMD_INVOCATION_ID ",
            "curl -I https://example.org",
            "-I",
            "journalctl -Ib",
            "journalctl --invocations",
            "x--invocation=1",
        ] {
            assert!(!super::by_invocation(text), "{text}");
        }
    }

    #[test]
    fn a_unit_is_selected_whole_with_or_without_its_suffix_and_by_a_bounded_option() {
        let unit = |text: &str| selected(text).map(|program| program.unit);
        assert_eq!(unit("-u ssh"), Some("ssh.service"));
        assert_eq!(unit("journalctl -u ssh.service -b"), Some("ssh.service"));
        assert_eq!(unit("'-u systemd-pstore'"), Some("systemd-pstore.service"));
        assert_eq!(unit("--unit atomos-scand"), Some("atomos-scand.service"));
        assert_eq!(unit("x _SYSTEMD_UNIT=ssh.service"), Some("ssh.service"));
        assert_eq!(unit("-u sshd"), None);
        assert_eq!(unit("-u ssh.service.d"), None);
        assert_eq!(unit("--no-u ssh.service"), None);
        assert_eq!(unit("x--unit=ssh"), None);
        assert_eq!(unit("COREDUMP_SYSTEMD_UNIT=ssh.service"), None);
        assert_eq!(unit("-u \u{1}"), None);
        // Quoted for the shell.
        assert_eq!(unit("-u 'ssh.service'"), Some("ssh.service"));
        assert_eq!(
            unit("--unit=\"atomos-scand\""),
            Some("atomos-scand.service")
        );
        // A user or a unit to run in, not one to read.
        assert_eq!(unit("sudo -u atomos-scand id"), None);
        assert_eq!(unit("/usr/bin/sudo -n -u atomos-scand"), None);
        assert_eq!(unit("systemd-run --unit=ssh.service true"), None);
        assert_eq!(
            unit("sudo -u atomos-scand journalctl -u atomos-scand"),
            Some("atomos-scand.service")
        );
        // The identifier as an alternative reads the lost line; asked
        // beside the unit, both must hold, and it does not.
        assert_eq!(
            unit("_SYSTEMD_UNIT=ssh.service + SYSLOG_IDENTIFIER=sshd-session"),
            None
        );
        assert_eq!(
            unit("_SYSTEMD_UNIT=ssh.service SYSLOG_IDENTIFIER=sshd-session"),
            Some("ssh.service")
        );
        assert_eq!(
            unit("_SYSTEMD_UNIT=ssh.service + SYSLOG_IDENTIFIER=sshd-sessions"),
            Some("ssh.service")
        );
        // The identifier in the unit's own group is asked beside the unit.
        assert_eq!(
            unit("_SYSTEMD_UNIT=ssh.service SYSLOG_IDENTIFIER=sshd-session + _PID=1"),
            Some("ssh.service")
        );
        // A short option with its value joined, as getopt reads it.
        assert_eq!(unit("journalctl -ussh.service"), Some("ssh.service"));
        assert_eq!(unit("journalctl -utf8"), None);
        // Other programs' `-u`: processes and a variable.
        assert_eq!(unit("pgrep -u atomos-scand"), None);
        assert_eq!(unit("env -u ssh true"), None);
    }

    #[test]
    fn a_format_s_constant_is_found_by_every_way_a_file_reaches_it_and_no_other() {
        let tree = super::Case {
            name: "constants reached by their module, the crate, a use, a glob, a rename and \
                   their path, and ways the rule does not follow",
            files: &[
                (
                    "crates/atomos-beta/src/lib.rs",
                    "pub mod net;\npub const ROOT: &str = \"ssh.service\";\npub const COUNT: u32 = 1;\n",
                ),
                (
                    "crates/atomos-beta/src/net/mod.rs",
                    "pub mod inner;\npub const NET: &str = \"systemd-pstore\";\n",
                ),
                (
                    "crates/atomos-beta/src/net/inner.rs",
                    "const LOCAL: &str = \"atomos-scand\";\n\
                     fn f() {\n    \
                     let a = format!(\"-u {}\", super::NET);\n    \
                     let b = format!(\"--unit={0} {{x}}\", crate::ROOT);\n    \
                     let c = format!(\"_SYSTEMD_UNIT={}\", &(LOCAL));\n    \
                     let d = format!(\"-u {}\", super::super::ROOT);\n    \
                     let e = format!(\"-u {}\", self::LOCAL);\n    \
                     let f = format!(\"-u {} {}\", LOCAL);\n    \
                     let g = format!(\"-u {x}\", y = 1);\n    \
                     let h = format!(\"-u {}\", crate::super::ROOT);\n}\n",
                ),
                (
                    "crates/atomos-beta/src/broken.rs",
                    "pub const B: &str = \"ssh\" (",
                ),
                (
                    "crates/atomos-delta/src/main.rs",
                    "fn main() { let _ = format!(\"-u {}\", super::X); }\n",
                ),
                (
                    "crates/atomos-gamma/tests/read.rs",
                    "use atomos_beta::net::*;\n\
                     use atomos_beta::ROOT as R;\n\
                     use atomos_beta::net;\n\
                     use atomos_beta::{missing::Gone};\n\
                     use atomos_beta;\n\
                     fn f() {\n    \
                     let a = format!(\"-u {NET}\");\n    \
                     let b = format!(\"-u {R}\");\n    \
                     let c = format!(\"-u {}\", net::NET);\n    \
                     let d = format!(\"-u {}\", crate::X);\n    \
                     let e = format!(\"-u {}\", Gone);\n    \
                     let f = json!({\"a\": \"-u ssh\"});\n    \
                     let g = format!(\"-u {}\");\n    \
                     let h = format!(\"-u {}\", atomos_beta::broken::B);\n    \
                     let i = format!(\"-u {atomos_beta}\");\n}\n",
                ),
                (
                    "crates/loose.rs",
                    "fn f() { let _ = format!(\"-u {}\", crate::X); }\n",
                ),
                (
                    "fuzz/targets/read.rs",
                    "fn f() { let _ = format!(\"-u {}\", crate::X); }\n",
                ),
            ],
            links: &[],
        }
        .tree();
        let (pstore, ssh, scand) = (
            program("systemd-pstore.service"),
            program("ssh.service"),
            program("atomos-scand.service"),
        );
        let inner = "crates/atomos-beta/src/net/inner.rs";
        let read = "crates/atomos-gamma/tests/read.rs";
        assert_eq!(
            (RULE.check)(&tree)
                .into_iter()
                .map(|finding| (finding.path, finding.line, finding.message))
                .collect::<Vec<_>>(),
            [
                (inner, 3, &pstore),
                (inner, 4, &ssh),
                (inner, 5, &scand),
                (inner, 6, &ssh),
                (inner, 7, &scand),
                (inner, 8, &scand),
                (read, 7, &pstore),
                (read, 8, &ssh),
                (read, 9, &pstore),
                (read, 12, &ssh),
            ]
            .map(|(path, line, message)| (path.to_owned(), line, message.clone()))
        );
    }

    #[test]
    fn a_placeholder_that_is_no_identifier_resolves_to_nothing() {
        let tree = super::Case {
            name: "a format whose braces hold a string",
            files: &[(
                "crates/atomos-alpha/src/quoted.rs",
                "fn f() { let _ = format!(\"-u {\\\"connections\\\"}\"); }",
            )],
            links: &[],
        }
        .tree();
        assert_eq!((RULE.check)(&tree), []);
    }
}
