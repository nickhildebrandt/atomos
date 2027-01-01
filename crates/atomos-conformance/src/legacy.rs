// SPDX-License-Identifier: Apache-2.0

//! §10, the CI's shell only shrinks (rules C-LEGACY-1 and C-LEGACY-2;
//! decision 0200; archreview-r139 R139-12; the coordinator's rulings of
//! 2026-12-30).
//!
//! The CI is a Rust program since decision 0200's slice CI-2, and new
//! checks are written only in Rust: the stages not yet ported run from
//! `ci/legacy.sh`, each ported out of it whole and deleted there in the same
//! commit, and the script goes with the last of them (slice CI-8). A check
//! of the script is changed there only to mend it, and no script of `ci/`
//! takes a new check. Two rules over a change hold that:
//!
//! - **C-LEGACY-1** ([`SHRINKS`]): each commit, and the change as a whole,
//!   holds `ci/legacy.sh`'s lines, its shell functions and its checks (the
//!   functions named `check_...`) at most as many as the tree before it
//!   held, and a commit that writes the script where the tree before it
//!   held none -- once it is deleted -- fails. A mend of a stage gives back,
//!   in its commit, the lines and functions it takes. The rule bounds that
//!   one path: a script moved to another name is no longer it, and its new
//!   name under `ci/` is C-LEGACY-2's.
//! - **C-LEGACY-2** ([`SCRIPTS`]): no commit adds a shell file under `ci/`
//!   -- none written anew, none renamed there; a shell file is one named
//!   `.sh`, or one whose `#!` line names a shell. A script of `ci/` that
//!   stands -- a machine's set-up, a release's step -- is mended in place;
//!   `ci/legacy.sh` itself is C-LEGACY-1's.
//!
//! Their limit: the other shell files of `ci/` that stand are counted by
//! neither rule, so one may grow where it is mended; and a file moved out
//! of `ci/` is read by neither, as both read only the files named below.
//!
//! Both hold the commits made since they were laid, as the rule of
//! foldtrainb5 that first held the ruling did: a step whose tree before
//! holds no file of this module ([`RULE`]) is older than the rules and
//! judged by neither, so that a change from a base below them -- a line's
//! commits written before them among it -- is not held to what nobody was
//! held to when it was written.
//!
//! What C-LEGACY-1 counts is the script's text as Git holds it:
//!
//! - **a line**, every line of the text, the last one too where no line feed
//!   ends it, so that nothing grows hidden after the last feed; a line made
//!   longer is no line more: the rule bounds the script's lines and
//!   functions, as the ruling names them, not its bytes;
//! - **a function**, every definition of a shell function as bash reads
//!   one -- `name()`, `name ( )`, `function name`, `function name()` --
//!   wherever a command may begin: at a line's start, after a separator or
//!   an opening or closing (`;`, `&`, `|`, `(`, `)`, `{`) and after the
//!   reserved words a command follows (`then`, `do`, `else`, ...), so that
//!   `x=1; check_b() {`, a case's `a) f() {` and a second definition on one
//!   line count; whatever the name holds that bash takes in one (`check_a`,
//!   `stage-b`); nested definitions and a breaker's planted ones as much as
//!   the script's own. A word with `=` in it before `()` is an assignment
//!   (`list=()`), and an `awk` program's `function name(a, b)`, whose
//!   parentheses hold its parameters, is no shell function;
//! - **a check**, every function whose name begins `check_`.
//!
//! The text is lexed as bash lexes it, its state carried from line to line
//! ([`Lexer`]): what single or double quotes, `$'...'` or a parameter's
//! expansion hold, what follows a comment's `#`, and the lines of a
//! here-document define nothing, however many lines they span, and a
//! command substitution's commands are read as commands. So the Python and
//! the `awk` programs the script holds in quotes and here-documents count no
//! function.
//!
//! A tree is one of decision 0200's CI where it holds the script, or the
//! driver that took its stages over, `atomos-ci`, by its manifest: the two
//! came in together, with [`INTRODUCED`], and a tree with the driver but
//! without the script is one the script was deleted from. The rules read
//! those two files, `ci/` and this module's file of every commit of a
//! change, and nothing else.

use std::collections::VecDeque;
use std::fmt;

use crate::change::{Change, ChangeRule, Compared, Pair, holds_the_file};
use crate::{Cases, Class, Expected, Finding, PairBreaker, Tree};

/// The id of the rule over the script.
const SHRINKS_ID: &str = "C-LEGACY-1";

/// The id of the rule over the shell files of `ci/`.
const SCRIPTS_ID: &str = "C-LEGACY-2";

/// The script, from the repository's root.
const SCRIPT: &str = "ci/legacy.sh";

/// The CI's own files, the script among them.
const CI: &str = "ci/";

/// The manifest of the CI's driver, which took the script's stages over.
const DRIVER: &str = "crates/atomos-ci/Cargo.toml";

/// This module's own file: a tree that holds it was written under its
/// rules, and a step whose tree before holds it is judged by them.
const RULE: &str = "crates/atomos-conformance/src/legacy.rs";

/// The commit that brought the script and the driver in, slices CI-1 and
/// CI-2 of decision 0200: before it, no tree holds either, and nothing is
/// compared.
const INTRODUCED: &str = "84cff5f49dbcb871fb77393a54375d340f9137d2";

/// What a finding of C-LEGACY-1 closes with: decision 0200's word, and what
/// the rule asks of a mend.
const PORT: &str = "new checks are written only in Rust from CI-2 on, each stage of the script \
                    ported out of it and deleted there, the script with the last (decision 0200, \
                    slice CI-8); a mend of the script gives back in its commit the lines and \
                    functions it takes (C-LEGACY-1)";

/// What a finding of C-LEGACY-2 closes with.
const MENDED: &str = "new checks are written only in Rust (decision 0200): a script of ci/ that \
                      stands is mended in place, and none is added or moved to a new name there \
                      (C-LEGACY-2)";

/// The shells whose scripts C-LEGACY-2 knows by their `#!` line.
const SHELLS: [&[u8]; 7] = [b"sh", b"bash", b"dash", b"ash", b"ksh", b"mksh", b"zsh"];

/// The rule over each commit of a change against the tree before it.
pub(crate) const SHRINKS: ChangeRule = ChangeRule {
    id: SHRINKS_ID,
    statement: "ci/legacy.sh only shrinks (decision 0200): each commit of a change made since the rule \
            was laid, and the change as a whole, holds the script's lines, its shell functions and \
            its checks at most as many as the tree before it, and once deleted the script is \
            never written again",
    verifies: &[],
    class: Class::Budget,
    places: &[SCRIPT, DRIVER, RULE],
    compared: Some(Compared {
        subject: SCRIPT,
        places: &[SCRIPT, DRIVER, RULE],
        present: of_the_ci,
        reads: holds_the_file,
        introduced: INTRODUCED,
        grown,
    }),
    held: None,
    breakers: Cases::of(BREAKERS),
    passers: Cases::of(PASSERS),
};

/// The rule over the shell files a commit adds under `ci/`.
pub(crate) const SCRIPTS: ChangeRule = ChangeRule {
    id: SCRIPTS_ID,
    statement: "no commit of a change made since the rule was laid adds a shell file under ci/ -- none \
            written anew, none renamed there -- but ci/legacy.sh, which is C-LEGACY-1's; a script \
            that stands is mended in place (decision 0200)",
    verifies: &[],
    class: Class::Budget,
    places: &[CI, DRIVER, RULE],
    compared: Some(Compared {
        subject: CI,
        places: &[CI, DRIVER, RULE],
        present: of_the_ci,
        reads: holds_the_file,
        introduced: INTRODUCED,
        grown: added,
    }),
    held: None,
    breakers: Cases::of(SCRIPTS_BREAKERS),
    passers: Cases::of(SCRIPTS_PASSERS),
};

/// Whether `tree` is one of decision 0200's CI: it holds the script, or the
/// driver that took its stages over.
fn of_the_ci(tree: &Tree) -> bool {
    tree.file(SCRIPT).is_some() || tree.file(DRIVER).is_some()
}

/// Whether the step of `change` is judged by this module's rules: the tree
/// before it holds their file ([`RULE`]), so that the step was written
/// under them.
fn laid(change: &Change<'_>) -> bool {
    change.before.file(RULE).is_some()
}

/// What the script holds, as C-LEGACY-1 counts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Size {
    /// Its lines, the last one too where no line feed ends it.
    lines: usize,
    /// Its shell functions, each by its definition.
    functions: usize,
    /// Its checks: the functions whose names begin `check_`.
    checks: usize,
}

impl Size {
    /// The size of the script `text`.
    fn of(text: &[u8]) -> Self {
        if text.is_empty() {
            return Self::default();
        }
        // The last line feed ends the last line: no line follows it.
        let text = text.strip_suffix(b"\n").unwrap_or(text);
        let mut lexer = Lexer::new();
        text.split(|byte| *byte == b'\n')
            .fold(Self::default(), |size, line| {
                let names = lexer.definitions(line);
                Self {
                    lines: size.lines + 1,
                    functions: size.functions + names.len(),
                    checks: size.checks + names.iter().filter(|name| is_check(name)).count(),
                }
            })
    }

    /// Whether it holds more lines, functions or checks than `before`.
    fn exceeds(self, before: Self) -> bool {
        self.lines > before.lines
            || self.functions > before.functions
            || self.checks > before.checks
    }
}

/// `count` and its noun, `one` or `many` as the count asks.
fn counted(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

impl fmt::Display for Size {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}, {} and {}",
            counted(self.lines, "line", "lines"),
            counted(self.functions, "function", "functions"),
            counted(self.checks, "check", "checks")
        )
    }
}

/// Whether the function `name` is a check: its name begins `check_`, and
/// something follows.
fn is_check(name: &[u8]) -> bool {
    name.strip_prefix(b"check_")
        .is_some_and(|rest| !rest.is_empty())
}

/// Whether `byte` ends a word of the shell: a blank or a metacharacter.
fn ends_a_word(byte: u8) -> bool {
    b" \t|&;()<>".contains(&byte)
}

/// The name a line of the shell opens with, and what follows it, blanks
/// taken off: a word that opens no comment and holds no quote, expansion
/// or escape. None where the line opens with no such word.
fn name(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let length = line.iter().take_while(|byte| !ends_a_word(**byte)).count();
    let (word, rest) = line.split_at(length);
    (!word.is_empty()
        && !word.starts_with(b"#")
        && !word.iter().any(|byte| b"$\"'`\\".contains(byte)))
    .then(|| (word, rest.trim_ascii_start()))
}

/// Whether `rest` opens with an empty pair of parentheses, blanks allowed
/// between them: `()`, `( )`.
fn empty_parentheses(rest: &[u8]) -> bool {
    rest.strip_prefix(b"(")
        .is_some_and(|inside| inside.trim_ascii_start().starts_with(b")"))
}

/// The reserved words after which a command begins again: what follows
/// them on a line is read as a command's start.
const OPENING: [&[u8]; 9] = [
    b"then", b"do", b"else", b"elif", b"if", b"while", b"until", b"!", b"time",
];

/// The shell function `rest`, a command's start, defines, by its name:
/// after its blanks and the reserved words a command follows, a name and
/// `()` -- a word with `=` in it is an assignment there --, or the keyword
/// `function` and a name, followed by nothing, a comment, a brace or `()`.
/// None where it defines none.
fn defines(rest: &[u8]) -> Option<&[u8]> {
    let mut rest = rest.trim_ascii_start();
    while let Some(after) = OPENING.iter().find_map(|word| {
        rest.strip_prefix(*word)
            .filter(|after| after.first().is_none_or(u8::is_ascii_whitespace))
    }) {
        rest = after.trim_ascii_start();
    }
    if let Some(after) = rest.strip_prefix(b"function")
        && after.first().is_some_and(u8::is_ascii_whitespace)
    {
        return name(after.trim_ascii_start())
            .filter(|(_, rest)| {
                rest.is_empty()
                    || rest.starts_with(b"#")
                    || rest.starts_with(b"{")
                    || empty_parentheses(rest)
            })
            .map(|(word, _)| word);
    }
    name(rest)
        .filter(|(word, rest)| !word.contains(&b'=') && empty_parentheses(rest))
        .map(|(word, _)| word)
}

/// What a byte of the script means where it stands: the lexer's context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Context {
    /// Commands -- the script's own, or a command substitution's,
    /// `$( ... )` --, with the parentheses opened in them and not yet
    /// closed.
    Commands {
        /// The parentheses open: a subshell's, a definition's `()`.
        open: usize,
    },
    /// Between double quotes: a backslash escapes, `$(` and `${` nest.
    Double,
    /// Between single quotes: nothing but the closing quote.
    Single,
    /// Between `$'` and `'`: a backslash escapes.
    Ansi,
    /// A parameter's expansion, `${ ... }`, whose quotes are its own.
    Parameter,
}

/// A here-document a line opens, whose lines are its text, no command.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Document {
    /// The line that ends it, its quotes taken off.
    delimiter: Vec<u8>,
    /// Whether the tabs that open its lines are taken off (`<<-`).
    tabs: bool,
}

/// The script read line by line as bash lexes it: where a command may
/// begin, and what a quote, a comment or a here-document holds, carried
/// from line to line.
#[derive(Debug)]
struct Lexer {
    /// The script's own commands, beneath every context opened in them.
    script: Context,
    /// The contexts opened above the script's commands, the innermost
    /// last.
    contexts: Vec<Context>,
    /// The here-documents whose lines come next, in their order.
    documents: VecDeque<Document>,
}

impl Lexer {
    /// The lexer at the script's start.
    fn new() -> Self {
        Self {
            script: Context::Commands { open: 0 },
            contexts: Vec::new(),
            documents: VecDeque::new(),
        }
    }

    /// The names of the shell functions `line`, the script's next, defines:
    /// one for each place a command may begin -- the line's start in
    /// commands, and after each separator, opening or closing -- that
    /// [`defines`] one at. A quote's text, a comment and a here-document's
    /// lines define nothing; `{` opens a group only as a word of its own.
    fn definitions<'line>(&mut self, line: &'line [u8]) -> Vec<&'line [u8]> {
        let mut found = Vec::new();
        if let Some(document) = self.documents.front() {
            let tabs = if document.tabs {
                line.iter().take_while(|byte| **byte == b'\t').count()
            } else {
                0
            };
            if line.get(tabs..) == Some(document.delimiter.as_slice()) {
                self.documents.pop_front();
            }
            return found;
        }
        let at = |index: usize| line.get(index..).and_then(defines);
        if self
            .contexts
            .last()
            .is_none_or(|context| matches!(context, Context::Commands { .. }))
        {
            found.extend(defines(line));
        }
        let mut escaped = false;
        // Whether the byte before ends a word: the line's start, a blank or
        // a metacharacter.
        let mut after_a_word = true;
        let mut index = 0;
        while let Some(&byte) = line.get(index) {
            let starts_a_word = after_a_word;
            after_a_word = ends_a_word(byte);
            let next = line.get(index + 1).copied();
            index += 1;
            if escaped {
                escaped = false;
                continue;
            }
            // Whether a command substitution is open, which `)` closes.
            let nested = !self.contexts.is_empty();
            let context = self.contexts.last_mut().unwrap_or(&mut self.script);
            match (*context, byte, next) {
                (Context::Single | Context::Ansi, b'\'', _)
                | (Context::Double, b'"', _)
                | (Context::Parameter, b'}', _) => {
                    self.contexts.pop();
                }
                (Context::Single, ..) => {}
                (_, b'\\', _) => escaped = true,
                (Context::Ansi, ..) => {}
                (_, b'$', Some(b'(')) => {
                    self.contexts.push(Context::Commands { open: 0 });
                    index += 1;
                    after_a_word = true;
                    found.extend(at(index));
                }
                (_, b'$', Some(b'{')) => {
                    self.contexts.push(Context::Parameter);
                    index += 1;
                }
                (Context::Double, ..) => {}
                (_, b'"', _) => self.contexts.push(Context::Double),
                (_, b'\'', _) => self.contexts.push(Context::Single),
                (Context::Commands { .. }, b'$', Some(b'\'')) => {
                    self.contexts.push(Context::Ansi);
                    index += 1;
                }
                (Context::Commands { .. }, b'#', _) if starts_a_word => break,
                (Context::Commands { open }, b'(', _) => {
                    *context = Context::Commands { open: open + 1 };
                    if starts_a_word {
                        found.extend(at(index));
                    }
                }
                (Context::Commands { open: 0 }, b')', _) if nested => {
                    self.contexts.pop();
                }
                (Context::Commands { open }, b')', _) => {
                    *context = Context::Commands {
                        open: open.saturating_sub(1),
                    };
                    found.extend(at(index));
                }
                (Context::Commands { .. }, b';' | b'&' | b'|', _) => {
                    found.extend(at(index));
                }
                (Context::Commands { .. }, b'{', _) if starts_a_word => {
                    after_a_word = true;
                    found.extend(at(index));
                }
                (Context::Commands { .. }, b'<', Some(b'<')) => {
                    // Past the operator `<<`.
                    index += 1;
                    if line.get(index) == Some(&b'<') {
                        // A here-string, `<<<`: a word, no document.
                        index += 1;
                    } else if let Some((document, end)) = opened(line, index) {
                        self.documents.push_back(document);
                        index = end;
                    }
                    after_a_word = true;
                }
                (Context::Parameter | Context::Commands { .. }, ..) => {}
            }
        }
        found
    }
}

/// The here-document that the operator `<<` just before `from` in `line`
/// opens, and where its delimiter's word ends: `<<-` takes the tabs off its
/// lines, and the delimiter is its word with its quotes taken off.
fn opened(line: &[u8], from: usize) -> Option<(Document, usize)> {
    let rest = line.get(from..)?;
    let (tabs, rest) = match rest.strip_prefix(b"-") {
        Some(after) => (true, after),
        None => (false, rest),
    };
    let word = rest.trim_ascii_start();
    let length = word.iter().take_while(|byte| !ends_a_word(**byte)).count();
    let delimiter: Vec<u8> = word
        .iter()
        .take(length)
        .copied()
        .filter(|byte| !b"'\"\\".contains(byte))
        .collect();
    let end = line.len() - word.len() + length;
    (!delimiter.is_empty()).then_some((Document { delimiter, tabs }, end))
}

/// What the step of `change` breaks of C-LEGACY-1, where it was written
/// under the rule: the script written where the tree before held none, or
/// holding more lines, functions or checks than that tree's. A step that
/// deletes it, or leaves it no larger, breaks nothing.
fn grown(change: &Change<'_>) -> Vec<Finding> {
    let Some(now) = change
        .tree
        .file(SCRIPT)
        .filter(|_| laid(change))
        .map(Size::of)
    else {
        return Vec::new();
    };
    // The tree before as Git holds it: a script an earlier commit of the
    // change deleted, written again, is written where the tree before held
    // none, whatever the change's base held.
    let said = match change.parent.file(SCRIPT).map(Size::of) {
        None => format!(
            "{SCRIPT} is written again, {now}, where the tree before holds none: once deleted, \
             it is deleted for good"
        ),
        Some(before) if now.exceeds(before) => {
            format!("{SCRIPT} grows from {before} to {now}")
        }
        Some(_) => return Vec::new(),
    };
    vec![Finding {
        path: SCRIPT.to_owned(),
        line: 0,
        column: 0,
        rule: SHRINKS_ID,
        message: format!("{said} -- {PORT}"),
    }]
}

/// Whether the file at `path` holding `text` is a shell file: its name ends
/// `.sh`, in any case, or its `#!` line names a shell ([`SHELLS`]), by its path or
/// through `env`.
fn is_shell(path: &str, text: &[u8]) -> bool {
    if std::path::Path::new(path)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("sh"))
    {
        return true;
    }
    let Some(interpreter) = text.strip_prefix(b"#!") else {
        return false;
    };
    let first = interpreter
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    let mut words = first
        .split(u8::is_ascii_whitespace)
        .filter(|word| !word.is_empty());
    let program = |word: &[u8]| -> Vec<u8> {
        word.rsplit(|byte| *byte == b'/')
            .next()
            .unwrap_or_default()
            .to_vec()
    };
    let mut named = words.next().map(program);
    if named.as_deref() == Some(b"env".as_slice()) {
        named = words.find(|word| !word.starts_with(b"-")).map(program);
    }
    named.is_some_and(|named| SHELLS.contains(&named.as_slice()))
}

/// The shell files under `ci/` of `tree`, but the script, each with its
/// text.
fn shell_files(tree: &Tree) -> impl Iterator<Item = (&str, &[u8])> {
    tree.under(&[CI])
        .filter(|(path, text)| *path != SCRIPT && is_shell(path, text))
}

/// What the step of `change` breaks of C-LEGACY-2, where it was written
/// under the rule: each shell file under `ci/` the tree before has not --
/// said as a rename where a shell file the step takes out, the script
/// among them, held the same text. One the change's base held and an
/// earlier commit took out is put back, not added.
fn added(change: &Change<'_>) -> Vec<Finding> {
    if !laid(change) {
        return Vec::new();
    }
    shell_files(change.tree)
        .filter(|(path, _)| change.before.file(path).is_none())
        .map(|(path, text)| {
            let renamed = change
                .before
                .under(&[CI])
                .find(|(was, held)| {
                    *held == text && change.tree.file(was).is_none() && is_shell(was, held)
                })
                .map_or_else(String::new, |(was, _)| format!(", {was} renamed to it"));
            Finding {
                path: path.to_owned(),
                line: 0,
                column: 0,
                rule: SCRIPTS_ID,
                message: format!(
                    "{path} is a shell file under {CI} that the tree before holds not{renamed} -- \
                     {MENDED}"
                ),
            }
        })
        .collect()
}

/// The script of the cases' base: a stage and the check it asks, seven
/// lines, two functions and one check.
const BASE: &str = "#!/usr/bin/env bash\nstage_a() {\n    check_a\n}\ncheck_a() {\n    :\n}\n";

/// The driver's manifest, as the cases need it.
const MANIFEST: &str = "[package]\nname = \"atomos-ci\"\n";

/// The day of every case.
const DAY: &str = "2026-12-30";

/// Changes that break C-LEGACY-1.
const BREAKERS: &[PairBreaker] = &[
    PairBreaker {
        name: "a line added to a check",
        base: &[(SCRIPT, BASE), (RULE, "")],
        tree: &[
            (
                SCRIPT,
                "#!/usr/bin/env bash\nstage_a() {\n    check_a\n}\ncheck_a() {\n    :\n    :\n}\n",
            ),
            (RULE, ""),
        ],
        today: DAY,
        expects: Cases::of(&[Expected {
            path: "ci/legacy.sh",
            line: 0,
            says: "ci/legacy.sh grows from 7 lines, 2 functions and 1 check to 8 lines, 2 functions and 1 check -- new checks are written only in Rust from CI-2 on, each stage of",
        }]),
    },
    PairBreaker {
        name: "a check added in place of one taken out, with more lines",
        base: &[(SCRIPT, BASE), (RULE, "")],
        tree: &[
            (
                SCRIPT,
                "#!/usr/bin/env bash\nstage_a() {\n    check_b\n}\ncheck_b() {\n    :\n    :\n}\n",
            ),
            (RULE, ""),
        ],
        today: DAY,
        expects: Cases::of(&[Expected {
            path: "ci/legacy.sh",
            line: 0,
            says: "ci/legacy.sh grows from 7 lines, 2 functions and 1 check to 8 lines, 2 functions and 1 check -- new checks are written only in Rust from CI-2 on, each stage of",
        }]),
    },
    PairBreaker {
        name: "a check added, the lines kept fewer",
        base: &[(SCRIPT, BASE), (RULE, "")],
        tree: &[
            (
                SCRIPT,
                "#!/usr/bin/env bash\nstage_a() {\n    check_a; check_b\n}\ncheck_a() { :; }\n\
                 check_b() { :; }\n",
            ),
            (RULE, ""),
        ],
        today: DAY,
        expects: Cases::of(&[Expected {
            path: "ci/legacy.sh",
            line: 0,
            says: "ci/legacy.sh grows from 7 lines, 2 functions and 1 check to 6 lines, 3 functions and 2 checks -- new checks are written only in Rust from CI-2 on, each stage",
        }]),
    },
    PairBreaker {
        name: "a stage's lines turned into a check, the lines and functions kept",
        base: &[(SCRIPT, BASE), (RULE, "")],
        tree: &[
            (
                SCRIPT,
                "#!/usr/bin/env bash\ncheck_b() {\n    check_a\n}\ncheck_a() {\n    :\n}\n",
            ),
            (RULE, ""),
        ],
        today: DAY,
        expects: Cases::of(&[Expected {
            path: "ci/legacy.sh",
            line: 0,
            says: "ci/legacy.sh grows from 7 lines, 2 functions and 1 check to 7 lines, 2 functions and 2 checks -- new checks are written only in Rust from CI-2 on, each stage",
        }]),
    },
    PairBreaker {
        name: "the script written again after it was deleted",
        base: &[(DRIVER, MANIFEST), (RULE, "")],
        tree: &[
            (DRIVER, MANIFEST),
            (SCRIPT, "#!/usr/bin/env bash\n"),
            (RULE, ""),
        ],
        today: DAY,
        expects: Cases::of(&[Expected {
            path: "ci/legacy.sh",
            line: 0,
            says: "ci/legacy.sh is written again, 1 line, 0 functions and 0 checks, where the tree before holds none: once deleted, it is deleted for good -- new checks are",
        }]),
    },
];

/// Changes that keep C-LEGACY-1.
const PASSERS: &[Pair] = &[
    Pair {
        name: "a check ported away",
        base: &[(SCRIPT, BASE), (RULE, "")],
        tree: &[
            (SCRIPT, "#!/usr/bin/env bash\nstage_a() {\n    :\n}\n"),
            (RULE, ""),
        ],
        today: DAY,
    },
    Pair {
        name: "a check mended in place, no line or function more",
        base: &[(SCRIPT, BASE), (RULE, "")],
        tree: &[
            (
                SCRIPT,
                "#!/usr/bin/env bash\nstage_a() {\n    check_a\n}\ncheck_a() {\n    true\n}\n",
            ),
            (RULE, ""),
        ],
        today: DAY,
    },
    Pair {
        name: "a check's name said in a stage, no function defined",
        base: &[(SCRIPT, BASE), (RULE, "")],
        tree: &[
            (
                SCRIPT,
                "#!/usr/bin/env bash\nstage_a() {\n    check_b\n}\ncheck_a() {\n    :\n}\n",
            ),
            (RULE, ""),
        ],
        today: DAY,
    },
    Pair {
        name: "the script deleted with its last stage",
        base: &[(SCRIPT, BASE), (DRIVER, MANIFEST), (RULE, "")],
        tree: &[(DRIVER, MANIFEST), (RULE, "")],
        today: DAY,
    },
    Pair {
        name: "a commit older than the rule grows the script",
        base: &[(SCRIPT, BASE)],
        tree: &[(
            SCRIPT,
            "#!/usr/bin/env bash\nstage_a() {\n    check_a\n}\ncheck_a() {\n    :\n    :\n}\n",
        )],
        today: DAY,
    },
];

/// A machine's set-up script of the cases.
const SETUP: &str = "#!/bin/sh\nset -eu\n";

/// Changes that break C-LEGACY-2.
const SCRIPTS_BREAKERS: &[PairBreaker] = &[
    PairBreaker {
        name: "a shell script added under ci/",
        base: &[(SCRIPT, BASE), (RULE, "")],
        tree: &[(SCRIPT, BASE), ("ci/new.sh", SETUP), (RULE, "")],
        today: DAY,
        expects: Cases::of(&[Expected {
            path: "ci/new.sh",
            line: 0,
            says: "ci/new.sh is a shell file under ci/ that the tree before holds not -- new checks are written only in Rust (decision 0200): a script of ci/ that stands is",
        }]),
    },
    PairBreaker {
        name: "a script of ci/ renamed",
        base: &[(SCRIPT, BASE), ("ci/setup.sh", SETUP), (RULE, "")],
        tree: &[(SCRIPT, BASE), ("ci/stages/setup.sh", SETUP), (RULE, "")],
        today: DAY,
        expects: Cases::of(&[Expected {
            path: "ci/stages/setup.sh",
            line: 0,
            says: "ci/stages/setup.sh is a shell file under ci/ that the tree before holds not, ci/setup.sh renamed to it -- new checks are written only in Rust (decision 0200):",
        }]),
    },
    PairBreaker {
        name: "the script itself moved to another name",
        base: &[(SCRIPT, BASE), (DRIVER, MANIFEST), (RULE, "")],
        tree: &[("ci/stages.sh", BASE), (DRIVER, MANIFEST), (RULE, "")],
        today: DAY,
        expects: Cases::of(&[Expected {
            path: "ci/stages.sh",
            line: 0,
            says: "ci/stages.sh is a shell file under ci/ that the tree before holds not, ci/legacy.sh renamed to it -- new checks are written only in Rust (decision 0200): a",
        }]),
    },
    PairBreaker {
        name: "a shell script without .sh, by its #! line through env",
        base: &[(SCRIPT, BASE), (RULE, "")],
        tree: &[
            (SCRIPT, BASE),
            ("ci/check", "#!/usr/bin/env -S bash -eu\n"),
            (RULE, ""),
        ],
        today: DAY,
        expects: Cases::of(&[Expected {
            path: "ci/check",
            line: 0,
            says: "ci/check is a shell file under ci/ that the tree before holds not -- new checks are written only in Rust (decision 0200): a script of ci/ that stands is mended",
        }]),
    },
];

/// Changes that keep C-LEGACY-2.
const SCRIPTS_PASSERS: &[Pair] = &[
    Pair {
        name: "a script of ci/ mended in place",
        base: &[(SCRIPT, BASE), ("ci/setup.sh", SETUP), (RULE, "")],
        tree: &[
            (SCRIPT, BASE),
            ("ci/setup.sh", "#!/bin/sh\nset -eu\nexit 0\n"),
            (RULE, ""),
        ],
        today: DAY,
    },
    Pair {
        name: "a script of ci/ taken out",
        base: &[(SCRIPT, BASE), ("ci/setup.sh", SETUP), (RULE, "")],
        tree: &[(SCRIPT, BASE), (RULE, "")],
        today: DAY,
    },
    Pair {
        name: "a list and a program of no shell added under ci/",
        base: &[(SCRIPT, BASE), (RULE, "")],
        tree: &[
            (SCRIPT, BASE),
            ("ci/rows.tsv", "# kind: data\n"),
            ("ci/plain", "no line of an interpreter\n"),
            ("ci/table.py", "#!/usr/bin/env python3\n"),
            ("ci/empty", "#!\n"),
            (RULE, ""),
        ],
        today: DAY,
    },
    Pair {
        name: "the script grown, which is C-LEGACY-1's",
        base: &[(SCRIPT, BASE), (RULE, "")],
        tree: &[
            (SCRIPT, "#!/usr/bin/env bash\n:\n:\n:\n:\n:\n:\n:\n:\n"),
            (RULE, ""),
        ],
        today: DAY,
    },
    Pair {
        name: "a commit older than the rule adds a shell script",
        base: &[(SCRIPT, BASE)],
        tree: &[(SCRIPT, BASE), ("ci/new.sh", SETUP)],
        today: DAY,
    },
];

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        DRIVER, INTRODUCED, MANIFEST, RULE, SCRIPT, SCRIPTS, SHRINKS, Size, defines, is_check,
        is_shell, opened,
    };
    use crate::{ChangeRule, Day, History, Step, Tree, check_history};

    /// A step named `name` whose tree holds `files` and the rules' file:
    /// one written under them.
    fn step(name: &str, files: &[(&str, &str)]) -> Step {
        let mut step = older(name, files);
        step.tree.insert(RULE, "");
        step
    }

    /// A step named `name` whose tree holds `files` alone: one written
    /// before the rules were laid.
    fn older(name: &str, files: &[(&str, &str)]) -> Step {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        Step {
            name: name.to_owned(),
            tree,
        }
    }

    /// What `rule` says of the change from `base` through `steps`, its first
    /// step's parent the base, each finding written out.
    fn judged(rule: ChangeRule, base: Step, steps: Vec<Step>) -> Vec<String> {
        let history = History {
            start: Some(base.clone()),
            base,
            steps,
            today: Day::written("2026-12-30").expect("a day"),
            based: std::collections::BTreeSet::new(),
        };
        check_history(&[rule], &history)
            .findings
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// What C-LEGACY-1 says of the change from `base` through `steps`.
    fn said(base: Step, steps: Vec<Step>) -> Vec<String> {
        judged(SHRINKS, base, steps)
    }

    /// Equivalence partitioning over a line's end: every line is counted,
    /// the last one too where no line feed ends it, and an empty text has
    /// none. The oracle is the line as a reader of the text sees it.
    ///
    /// Verifies: C-LEGACY-1
    #[test]
    fn every_line_is_counted_the_last_one_without_its_feed_too() {
        let lines = |text: &str| Size::of(text.as_bytes()).lines;
        assert_eq!(lines(""), 0);
        assert_eq!(lines("\n"), 1);
        assert_eq!(lines("a"), 1);
        assert_eq!(lines("a\n"), 1);
        assert_eq!(lines("a\nb"), 2);
        assert_eq!(lines("a\n\nb\n"), 3);
    }

    /// Equivalence partitioning over a command's start that defines a shell
    /// function and one that does not, the oracle bash itself: each of the
    /// defining forms is one bash takes as a function's definition
    /// (`declare -F` lists it, by the name said here), and none of the
    /// others is.
    ///
    /// Verifies: C-LEGACY-1
    #[test]
    fn a_function_is_counted_by_each_form_bash_defines_one_by() {
        for (line, name) in [
            ("check_a() {", "check_a"),
            ("check_a () {", "check_a"),
            ("check_a ( ) {", "check_a"),
            ("check_a(){ :; }", "check_a"),
            ("    nested() { :; }", "nested"),
            ("\tnested() {", "nested"),
            ("stage-b() {", "stage-b"),
            ("a.b:c() {", "a.b:c"),
            ("function check_a {", "check_a"),
            ("function check_a", "check_a"),
            ("function\tcheck_a() {", "check_a"),
            ("function check_a ( ) {", "check_a"),
            ("function a=b {", "a=b"),
            ("function =() {", "="),
            ("a#b() {", "a#b"),
            ("then_x() {", "then_x"),
            (" then check_a() {", "check_a"),
            ("do else function check_a {", "check_a"),
            ("function check_a # its comment", "check_a"),
        ] {
            assert_eq!(
                defines(line.as_bytes()),
                Some(name.as_bytes()),
                "{line:?} defines no function {name}"
            );
        }
        for line in [
            "",
            "    ",
            "# check_a() {",
            "#c() {",
            "check_a",
            "check_a \"$@\"",
            "list=()",
            "a=b() {",
            "local list=()",
            "$(check_a)",
            "\"check_a\"() {",
            "( check_a )",
            "check_a)",
            "    function group(prefix, tree,    depth) {",
            "function",
            "function ",
            "functions check_a {",
            "function check_a here",
            "function a$b {",
            "then",
        ] {
            assert_eq!(
                defines(line.as_bytes()),
                None,
                "{line:?} defines a function"
            );
        }
        assert_eq!(
            Size::of(b"a() {\n    b() { :; }\n}\n# c() {\nd=()\n"),
            Size {
                lines: 5,
                functions: 2,
                checks: 0
            }
        );
    }

    /// Equivalence partitioning over a function's name: a check is one
    /// whose name begins `check_` and goes on; any other is a function and
    /// no check. The oracle is the script's own naming of its checks
    /// (`ask_breakers`, the breaker list).
    ///
    /// Verifies: C-LEGACY-1
    #[test]
    fn a_check_is_a_function_named_check_and_more() {
        assert!(is_check(b"check_coverage_kept"));
        assert!(is_check(b"check_a1"));
        assert!(!is_check(b"check_"));
        assert!(!is_check(b"check-a"));
        assert!(!is_check(b"breaker_check_a"));
        assert!(!is_check(b"stage_contract"));
        assert_eq!(
            Size::of(b"check_a() { :; }\nstage_a() { check_b; }\ncheck_() { :; }\n"),
            Size {
                lines: 3,
                functions: 3,
                checks: 1
            }
        );
    }

    /// Equivalence partitioning over where a command may begin in a script,
    /// the oracle bash itself: each script's count is the number of
    /// functions `declare -F` lists after bash sourced it -- a definition
    /// after a separator, a reserved word, a group's brace or a case's
    /// pattern counts, and none in a quote, a comment, a here-document or a
    /// here-string's word, which the lexer carries from line to line.
    ///
    /// Verifies: C-LEGACY-1
    #[test]
    fn a_definition_counts_wherever_a_command_begins_and_nowhere_else() {
        for (script, functions) in [
            ("x=1; check_b() { :; }", 1),
            ("a() { :; }; b() { :; }", 2),
            ("if true; then c() { :; }; fi", 1),
            ("{ d() { :; }; }", 1),
            ("function e # its comment\n{ :; }", 1),
            ("true && f() { :; }", 1),
            ("false || g() { :; }", 1),
            ("case a in a) h() { :; } ;; esac", 1),
            ("echo 'i() { :; }'", 0),
            ("echo \"j() { :; }; k() { :; }\"", 0),
            ("echo l # ; m() { :; }", 0),
            ("n=x; echo ${#n}; o() { :; }", 1),
            (": '\nq() { :; }\n'", 0),
            ("cat <<'EOF'\nr() { :; }\nEOF\ns() { :; }", 1),
            ("cat <<-EOF\n\tt() { :; }\n\tEOF\nu() { :; }", 1),
            (
                "cat <<\"A\" <<B\nv() { :; }\nA\nw() { :; }\nB\nx() { :; }",
                1,
            ),
            ("read -r v <<<\"$x\"\ny() { :; }", 1),
            ("echo \"${1#\"$y\"/}\"; z() { :; }", 1),
            ("echo $'\\''; aa() { :; }", 1),
            ("echo $'a\\tb'; ab() { :; }", 1),
            ("x=\"$(echo ')')\"; ac() { :; }", 1),
            ("x=$((1 + (2)))\nad() { :; }", 1),
            ("echo \"\\\"; ae() { :; }\"", 0),
            ("echo \"${x:-\\}}\"; af() { :; }", 1),
            ("echo ${x:-'}'}; ag() { :; }", 1),
            ("echo \"${x:-${y}}\"; ah() { :; }", 1),
            ("echo ${x:-$(echo })}; ai() { :; }", 1),
            ("echo \"$(echo \"a;b\")\"; aj() { :; }", 1),
        ] {
            assert_eq!(
                Size::of(script.as_bytes()).functions,
                functions,
                "{script:?}"
            );
        }
        // A subshell's and a command substitution's definitions are the
        // script's all the same: bash defines them, in the subshell.
        assert_eq!(Size::of(b"( ak() { :; } )").functions, 1);
        assert_eq!(Size::of(b"x=$(al() { :; }; al)").functions, 1);
        // An operator `<<` with no word opens no here-document, and the
        // lines after it are read as commands.
        assert_eq!(opened(b"cat <<", 6), None);
        assert_eq!(Size::of(b"cat <<\nam() { :; }").functions, 1);
        assert_eq!(Size::of(b"cat <<-\nan() { :; }").functions, 1);
    }

    /// Example over a finding's words: the counts said with their nouns,
    /// one and many. The oracle is English.
    ///
    /// Verifies: C-LEGACY-1
    #[test]
    fn a_size_is_said_with_its_nouns() {
        assert_eq!(
            Size {
                lines: 1,
                functions: 1,
                checks: 1
            }
            .to_string(),
            "1 line, 1 function and 1 check"
        );
        assert_eq!(
            Size {
                lines: 7218,
                functions: 245,
                checks: 26
            }
            .to_string(),
            "7218 lines, 245 functions and 26 checks"
        );
    }

    /// State transition over a line of commits: the commit that grows the
    /// script is found by its name, the counts before and after and
    /// decision 0200's word, though a later commit takes the growth back;
    /// the change as a whole, no larger than its base, says nothing more.
    /// The oracle is the coordinator's ruling of 2026-12-30 (rulings-1230-
    /// 0700): `ci/legacy.sh` only shrinks, commit by commit.
    ///
    /// Verifies: C-LEGACY-1
    #[test]
    fn a_commit_that_grows_the_script_is_found_though_a_later_one_shrinks_it() {
        let base = step("base", &[(SCRIPT, "a\nb\n")]);
        assert_eq!(
            said(
                base,
                vec![
                    step("first", &[(SCRIPT, "a\nb\nc\n")]),
                    step("second", &[(SCRIPT, "a\n")]),
                    step("the index", &[(SCRIPT, "a\n")]),
                ]
            ),
            [
                "ci/legacy.sh:0:0: ci/legacy.sh grows from 2 lines, 0 functions and 0 checks to 3 \
                 lines, 0 functions and 0 checks -- new checks are written only in Rust from CI-2 \
                 on, each stage of the script ported out of it and deleted there, the script with \
                 the last (decision 0200, slice CI-8); a mend of the script gives back in its \
                 commit the lines and functions it takes (C-LEGACY-1) -- by first, against base \
                 (C-LEGACY-1)"
            ]
        );
    }

    /// State transition over the rules' laying: in a change from a base
    /// below them, a commit that grows the script or adds a shell file
    /// before they are laid is judged by neither, the commit that lays them
    /// neither, and a later one that does the same is found. The oracle is
    /// the coordinator's ruling of 2026-12-30 15:35: the rules judge only
    /// the commits made since they were laid.
    ///
    /// Verifies: C-LEGACY-1, C-LEGACY-2
    #[test]
    fn a_commit_made_before_the_rules_were_laid_is_held_to_neither() {
        let base = older("base", &[(SCRIPT, "a\n")]);
        let steps = vec![
            older("1111", &[(SCRIPT, "a\nb\n"), ("ci/one.sh", "")]),
            step("2222", &[(SCRIPT, "a\nb\nc\n"), ("ci/one.sh", "")]),
            step(
                "3333",
                &[
                    (SCRIPT, "a\nb\nc\nd\n"),
                    ("ci/one.sh", ""),
                    ("ci/two.sh", ""),
                ],
            ),
        ];
        let found = said(base.clone(), steps.clone());
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].ends_with("-- by 3333, against 2222 (C-LEGACY-1)"));
        let found = judged(SCRIPTS, base, steps);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].starts_with("ci/two.sh:0:0: ci/two.sh is a shell file"));
        assert!(found[0].ends_with("-- by 3333, against 2222 (C-LEGACY-2)"));
    }

    /// State transition over the script's deletion: deleted by one commit
    /// and written again, smaller, by a later one of the same change, the
    /// later is found, though the change as a whole holds less than its
    /// base; deleted on the base, a commit that writes it again is found,
    /// and so is the change as a whole, once. The oracle is decision 0200's
    /// slice CI-8: the script is deleted for good.
    ///
    /// Verifies: C-LEGACY-1
    #[test]
    fn the_script_written_again_after_its_deletion_is_found() {
        let found = said(
            step("base", &[(SCRIPT, "a\nb\n"), (DRIVER, MANIFEST)]),
            vec![
                step("first", &[(DRIVER, MANIFEST)]),
                step("second", &[(SCRIPT, "a\n"), (DRIVER, MANIFEST)]),
            ],
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with(
                "ci/legacy.sh:0:0: ci/legacy.sh is written again, 1 line, 0 functions and 0 \
                 checks, where the tree before holds none"
            ) && found[0].ends_with("-- by second, against first (C-LEGACY-1)"),
            "{found:?}"
        );
        let found = said(
            step("base", &[(DRIVER, MANIFEST)]),
            vec![
                step("first", &[(SCRIPT, "a\n"), (DRIVER, MANIFEST)]),
                step("the index", &[(SCRIPT, "a\nb\n"), (DRIVER, MANIFEST)]),
            ],
        );
        // In the order of their messages: the growth, then the two writings.
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(
            found[0].contains(
                "grows from 1 line, 0 functions and 0 checks to 2 lines, 0 functions and 0 \
                 checks -- "
            ) && found[0].ends_with("-- by the index, against first (C-LEGACY-1)"),
            "{found:?}"
        );
        assert!(
            found[1].contains("is written again, 1 line, 0 functions and 0 checks,")
                && found[1].ends_with("-- by first, against base (C-LEGACY-1)"),
            "{found:?}"
        );
        assert!(
            found[2].contains("is written again, 2 lines, 0 functions and 0 checks,")
                && found[2].ends_with("-- by the change as a whole, against base (C-LEGACY-1)"),
            "{found:?}"
        );
    }

    /// State transition at the rules' start: a tree of neither the script
    /// nor its driver is compared with nothing; the commit that brought
    /// them in stands as their introduction, and any other that brings
    /// the script into such a tree gives no verdict and fails. A step that
    /// changes the driver's manifest alone is compared and passes. The
    /// oracle is the frame's statement (`check_history`) and Git's
    /// history, where [`INTRODUCED`] brought both files in.
    ///
    /// Verifies: C-LEGACY-1, C-LEGACY-2
    #[test]
    fn the_rules_start_at_the_commit_that_brought_the_script_and_its_driver() {
        let before = step("before", &[("docs/ci.md", "")]);
        for (rule, subject) in [(SHRINKS, "ci/legacy.sh"), (SCRIPTS, "ci/")] {
            let history = History {
                start: Some(before.clone()),
                base: before.clone(),
                steps: vec![step(INTRODUCED, &[(SCRIPT, "a\n"), (DRIVER, MANIFEST)])],
                today: Day::written("2026-12-30").expect("a day"),
                based: std::collections::BTreeSet::new(),
            };
            let judged_history = check_history(&[rule], &history);
            assert_eq!(judged_history.findings, []);
            assert_eq!(
                judged_history.introduced,
                [format!(
                    "{}: {INTRODUCED} introduces {subject}, judged by nothing before it as its \
                     introduction",
                    rule.id
                )]
            );
            let found = judged(
                rule,
                before.clone(),
                vec![step("other", &[(SCRIPT, "a\n")])],
            );
            assert_eq!(found.len(), 1, "{found:?}");
            assert!(found[0].contains("no verdict"), "{found:?}");
        }
        assert_eq!(
            said(
                step("base", &[(SCRIPT, "a\n"), (DRIVER, MANIFEST)]),
                vec![step("first", &[(SCRIPT, "a\n"), (DRIVER, "[package]\n")])]
            ),
            Vec::<String>::new()
        );
    }

    /// Equivalence partitioning over a file of `ci/`: a shell file is one
    /// named `.sh`, or one whose `#!` line names a shell by its path or
    /// through `env` and its options; a file of another interpreter, of
    /// none or of an empty `#!` line is none. The oracle is the kernel's
    /// reading of `#!` (execve(2)) and env(1)'s of its words.
    ///
    /// Verifies: C-LEGACY-2
    #[test]
    fn a_shell_file_is_known_by_its_name_or_its_first_line() {
        for (path, text) in [
            ("ci/a.sh", ""),
            ("ci/A.SH", ""),
            ("ci/a", "#!/bin/sh\n"),
            ("ci/a", "#!/bin/bash -eu\nexit 0\n"),
            ("ci/a", "#! /usr/bin/dash"),
            ("ci/a", "#!/usr/bin/env bash\n"),
            ("ci/a", "#!/usr/bin/env -S zsh -f\n"),
            ("ci/a", "#!mksh\n"),
        ] {
            assert!(is_shell(path, text.as_bytes()), "{path} {text:?}");
        }
        for (path, text) in [
            ("ci/a.py", "#!/usr/bin/env python3\n"),
            ("ci/a", "#!/usr/bin/perl\n"),
            ("ci/a", "#!/usr/bin/env\n"),
            ("ci/a", "#!\n"),
            ("ci/a", "set -eu\n"),
            ("ci/a.shell", "# kind: data\n"),
        ] {
            assert!(!is_shell(path, text.as_bytes()), "{path} {text:?}");
        }
    }

    /// State transition over the shell files of `ci/` along a change: a
    /// script an earlier commit takes out and a later one puts back as the
    /// base held it is no addition; one put back under a new name is, and
    /// is said as a rename; two added at once are each found. The oracle
    /// is the coordinator's ruling of 2026-12-30 15:35: no shell file is
    /// added under `ci/`, none is renamed there.
    ///
    /// Verifies: C-LEGACY-2
    #[test]
    fn a_shell_file_put_back_passes_and_one_renamed_or_added_is_found() {
        let base = step("base", &[(SCRIPT, "a\n"), ("ci/setup.sh", "set -eu\n")]);
        assert_eq!(
            judged(
                SCRIPTS,
                base.clone(),
                vec![
                    step("first", &[(SCRIPT, "a\n")]),
                    step("second", &[(SCRIPT, "a\n"), ("ci/setup.sh", "set -eu\n")]),
                ]
            ),
            Vec::<String>::new()
        );
        let found = judged(
            SCRIPTS,
            base,
            vec![step(
                "first",
                &[
                    (SCRIPT, "a\n"),
                    ("ci/new/setup.sh", "set -eu\n"),
                    ("ci/other.sh", "other\n"),
                ],
            )],
        );
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(
            found[0].starts_with(
                "ci/new/setup.sh:0:0: ci/new/setup.sh is a shell file under ci/ that the tree \
                 before holds not, ci/setup.sh renamed to it -- new checks are written only in \
                 Rust (decision 0200): a script of ci/ that stands is mended in place, and none \
                 is added or moved to a new name there (C-LEGACY-2) -- by first, against base"
            ),
            "{found:?}"
        );
        assert!(
            found[1].starts_with(
                "ci/other.sh:0:0: ci/other.sh is a shell file under ci/ that the tree before \
                 holds not -- "
            ),
            "{found:?}"
        );
    }

    /// A script of up to 40 lines, each one of a few forms: definitions,
    /// commands, comments and blanks, each line a whole one that leaves no
    /// quote open -- a line taken out of a quote's middle makes its text
    /// commands, which may define a function more, and is no shrinking.
    fn script() -> impl Strategy<Value = Vec<String>> {
        prop::collection::vec(
            prop_oneof![
                "[a-z_]{1,8}\\(\\) \\{",
                "function [a-z_]{1,8} \\{",
                "    [a-z_]{1,8} [a-z$]{0,8}",
                "# [a-z() ]{0,12}",
                "\\}",
                "",
            ],
            0..40,
        )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property over the script's text: whatever whole lines a commit
        /// takes out of the script, the rest kept in their order, it
        /// passes; one line put in anywhere, whatever it holds, is found.
        /// The oracle is the ruling: the script only shrinks.
        ///
        /// Verifies: C-LEGACY-1
        #[test]
        fn any_lines_taken_out_pass_and_any_line_put_in_is_found(
            lines in script(),
            kept in prop::collection::vec(any::<bool>(), 40),
            added in "[ -~]{0,20}",
            at in 0_usize..41,
        ) {
            let text = |lines: &[&str]| {
                // Each line ended by its feed; no line, no text.
                let mut text = lines.join("\n");
                if !lines.is_empty() {
                    text.push('\n');
                }
                text
            };
            let all: Vec<&str> = lines.iter().map(String::as_str).collect();
            let base = step("base", &[(SCRIPT, &text(&all))]);
            let fewer: Vec<&str> = all
                .iter()
                .zip(&kept)
                .filter(|(_, keep)| **keep)
                .map(|(line, _)| *line)
                .collect();
            prop_assert_eq!(
                said(base.clone(), vec![step("fewer", &[(SCRIPT, &text(&fewer))])]),
                Vec::<String>::new()
            );
            let mut more = all.clone();
            more.insert(at.min(more.len()), &added);
            let found = said(base, vec![step("more", &[(SCRIPT, &text(&more))])]);
            prop_assert_eq!(found.len(), 1, "{:?}", found);
            prop_assert!(found[0].contains(" grows from "), "{:?}", found);
        }
    }
}
