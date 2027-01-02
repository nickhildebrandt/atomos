// SPDX-License-Identifier: Apache-2.0

//! PAM's stacks: a service's file in `/etc/pam.d`, `/usr/lib/pam.d` or the
//! vendor's `pam.d`, read as Linux-PAM 1.7.4 reads one
//! (`libpam/pam_handlers.c:_pam_parse_conf_file`, its lines assembled by
//! `libpam_internal/pam_line.c` and split by `libpam/pam_misc.c`).
//!
//! ```text
//! auth     [success=1 default=ignore] pam_unix.so nullok
//! session  optional  pam_systemd.so
//! -session optional  pam_gnome_keyring.so auto_start
//! account  include   common-account
//! ```
//!
//! A rule is a type -- `auth`, `account`, `password`, `session`, a `-`
//! before it to keep PAM from logging a module it cannot load --, a control
//! and a module with its arguments, or `include` or `substack` and another
//! stack's name. A module named without a path is in PAM's module
//! directory. A module PAM cannot load answers `module_unknown`, and the
//! control alone decides what that does: the stack bears its absence where
//! the control ignores it (`optional`, `sufficient`, `[module_unknown=ignore]`
//! or `[default=ignore]`), and fails without it otherwise -- the `-` only
//! silences the log (`pam_handlers.c:643-685`, `pam_dispatch.c:102-104`).
//!
//! A line PAM installs as one that fails -- an unknown type, no control, no
//! module --, a control it cannot read, which it makes fail, a file it
//! cannot read to its end, and what it reads otherwise than it is written
//! (a carriage return in a module's name; words after an included stack's
//! name) are refused, each at its line.
//!
//! Which libpam reads the stack is said ([`Libpam`]): Linux-PAM as
//! released, or Debian's, the PAM of the images built on Debian today.
//! Debian's libpam 1.7.0-5 reads a stack as Linux-PAM 1.7.4 does -- the
//! parser, the line assembly and the splitting into words are the same in
//! 1.7.0 and 1.7.4 but for the types of the arguments -- and one line
//! besides, by its patch `031_pam_include`: `@include` and another stack's
//! name, which includes the rules of every type of that stack where they
//! stand, as a line `include` does for one, and which Debian's own stacks
//! are written with (`@include common-auth`). Linux-PAM as released reads
//! `@include` as an unknown type; on today's images every stack, atomos's
//! own among them (the desktop's and the kiosk's), is read by Debian's.

/// The return codes a control's actions are given for, in Linux-PAM's
/// order (`libpam/pam_tokens.h:37-69`).
pub const CODES: [&str; 32] = [
    "success",
    "open_err",
    "symbol_err",
    "service_err",
    "system_err",
    "buf_err",
    "perm_denied",
    "auth_err",
    "cred_insufficient",
    "authinfo_unavail",
    "user_unknown",
    "maxtries",
    "new_authtok_reqd",
    "acct_expired",
    "session_err",
    "cred_unavail",
    "cred_expired",
    "cred_err",
    "no_module_data",
    "conv_err",
    "authtok_err",
    "authtok_recover_err",
    "authtok_lock_busy",
    "authtok_disable_aging",
    "try_again",
    "ignore",
    "abort",
    "authtok_expired",
    "module_unknown",
    "bad_item",
    "conv_again",
    "incomplete",
];

/// The code a module PAM cannot load answers (`pam_dispatch.c:102-104`).
const MODULE_UNKNOWN: usize = 28;

/// The code a module answers to be passed by (`PAM_IGNORE`).
const IGNORE: usize = 25;

/// The code of success, and the code that asks for a new token.
const SUCCESS: usize = 0;
const NEW_AUTHTOK_REQD: usize = 12;

/// The libpam that reads a stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Libpam {
    /// Linux-PAM 1.7.4 as released, which knows no `@include`.
    Linux,
    /// Debian's libpam 1.7.0-5, the PAM of the images built on Debian
    /// today: Linux-PAM's reading and Debian's `@include`
    /// (`debian/patches/031_pam_include`).
    Debian,
}

/// A stack: its rules in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stack {
    /// Its rules.
    pub rules: Vec<Rule>,
}

/// One rule of a stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// The line it begins at, from 1.
    pub line: usize,
    /// Its type.
    pub kind: Kind,
    /// Whether a `-` before its type keeps PAM from logging a module it
    /// cannot load.
    pub silent: bool,
    /// What it runs.
    pub entry: Entry,
}

/// A rule's type: the stack it is a rule of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `auth`: who someone is.
    Auth,
    /// `account`: whether they may.
    Account,
    /// `password`: changing their token.
    Password,
    /// `session`: what is set up and taken down around them.
    Session,
}

/// What a rule runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// A module, with its control's actions and its arguments.
    Module {
        /// What each return code does, by [`CODES`]; boxed, since the
        /// table is the bulk of a rule.
        actions: Box<[Action; 32]>,
        /// The module, as written: a path, or a name in PAM's module
        /// directory.
        path: String,
        /// Its arguments.
        arguments: Vec<String>,
    },
    /// `include`: the rules of this type of another stack, by its name --
    /// Debian's `@include` one of these for each type. Linux-PAM looks for a
    /// name without a path in the directories a service's stack is looked
    /// for in ([`directories`]); Debian's libpam in `/etc/pam.d` alone.
    Include(String),
    /// `substack`: likewise, as a stack of their own.
    Substack(String),
}

/// What a return code does to the stack (`pam_tokens.h:23-30`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// The module is passed by.
    Ignore,
    /// Its answer counts, and the stack goes on.
    Ok,
    /// Its answer counts, and the stack ends.
    Done,
    /// The stack fails, and goes on.
    Bad,
    /// The stack fails, and ends.
    Die,
    /// The stack's state is forgotten.
    Reset,
    /// The next this many modules are passed by.
    Jump(u32),
}

impl Rule {
    /// The module it runs, as written; none for an included stack.
    #[must_use]
    pub fn module(&self) -> Option<&str> {
        match &self.entry {
            Entry::Module { path, .. } => Some(path),
            Entry::Include(_) | Entry::Substack(_) => None,
        }
    }

    /// Whether the stack bears the absence of its module: whether its
    /// control ignores `module_unknown`.
    #[must_use]
    pub fn absence_borne(&self) -> bool {
        matches!(&self.entry, Entry::Module { actions, .. } if actions[MODULE_UNKNOWN] == Action::Ignore)
    }
}

atomos_error::error! {
    /// Why a text is no stack PAM reads as it is written.
    #[error("line {line}: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// The line, from 1.
        pub line: usize,
        /// What is wrong there.
        pub why: Refusal,
    }
}

atomos_error::error! {
    /// What is wrong with a rule.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// The file ends in a line continued, and PAM reads none of it
        /// (`pam_line.c:210-216`).
        #[error("the file ends in a continued line, and PAM refuses the file")]
        Continued,
        /// A type PAM does not know, which it installs as an `auth` rule that
        /// fails (`pam_handlers.c:130-138`).
        #[error("illegal module type: {0}")]
        Kind(String),
        /// No control (`:156-162`).
        #[error("no control flag supplied")]
        NoControl,
        /// A control PAM cannot read, all of whose actions it makes `bad`
        /// (`pam_misc.c:252-355`).
        #[error("{reason} in the control {control:?}")]
        Control {
            /// The control, as its token reads.
            control: String,
            /// Linux-PAM's words for what it expected.
            reason: &'static str,
        },
        /// A square bracket that is not closed, so that the token runs to the
        /// line's end (`pam_misc.c:76-85`).
        #[error("a '[' without its ']'")]
        Unclosed,
        /// No module (`pam_handlers.c:226-233`), or no stack to include
        /// (`:376-380`).
        #[error("no module name supplied")]
        NoModule,
        /// A module whose name PAM takes nothing from (`:577-602`): the file
        /// fails.
        #[error("{0:?} names no module")]
        Unnamed(String),
        /// A NUL, after which PAM reads nothing of the line, whatever continues
        /// it (`pam_line.c:113-122`).
        #[error("a NUL, after which PAM reads nothing of the line")]
        Nul,
        /// A carriage return, vertical tab or form feed in a word, which PAM
        /// reads as part of it (`pam_misc.c:49`).
        #[error("{0:?} holds a carriage return, vertical tab or form feed")]
        Blank(String),
        /// Words after an included stack's name, which PAM passes by
        /// (`pam_handlers.c:217-218`).
        #[error("words after the stack {0}, which PAM passes by")]
        AfterStack(String),
    }
}

/// The directories `libpam` reads a service's stack from, first to last:
/// `/etc/pam.d` and `/usr/lib/pam.d`, which Linux-PAM's source writes out,
/// and, for Linux-PAM 1.7.4 as released, built with the vendor's directory
/// `vendor`, `pam.d` in it (`libpam/pam_private.h:28-36`, `VENDORDIR`).
/// Debian's libpam 1.7.0-5 is built without one, and reads the two alone
/// (its library's `/etc/pam.d/%s` and `/usr/lib/pam.d/%s`): `vendor` is
/// not read for it. A stack of a name found in one hides those further
/// down; a name found in none is read from the fallback, `other`.
#[must_use]
pub fn directories(libpam: Libpam, vendor: &str) -> Vec<String> {
    let mut directories = vec!["/etc/pam.d".to_owned(), "/usr/lib/pam.d".to_owned()];
    if libpam == Libpam::Linux {
        directories.push(format!("{vendor}/pam.d"));
    }
    directories
}

/// A stack, `text`, as `libpam` reads it.
///
/// # Errors
///
/// [`Error`]: the first rule PAM refuses, makes fail or reads otherwise than
/// it is written.
pub fn read(text: &str, libpam: Libpam) -> Result<Stack, Error> {
    let mut rules = Vec::new();
    for (line, logical) in lines(text)? {
        let refused = |why| Error { line, why };
        let words = words(&logical).map_err(refused)?;
        match included(&words, libpam).map_err(refused)? {
            Some((silent, stack)) => {
                rules.extend(KINDS.map(|(_, kind)| Rule {
                    line,
                    kind,
                    silent,
                    entry: Entry::Include(stack.clone()),
                }));
            }
            None => rules.push(rule(line, &words).map_err(refused)?),
        }
    }
    Ok(Stack { rules })
}

/// The types, as a rule writes them, in the order Debian's `@include` is
/// read in here.
const KINDS: [(&str, Kind); 4] = [
    ("auth", Kind::Auth),
    ("account", Kind::Account),
    ("password", Kind::Password),
    ("session", Kind::Session),
];

/// Whether a line's words are Debian's `@include` (`pam_handlers.c` as its
/// patch `031_pam_include` makes it): its type `@include` in any case, a
/// `-` before it as before any type, and the stack's name where the control
/// would be; the line's `-`, and the name. Each type of the included stack
/// is read where the line stands -- the type asked for, every type at the
/// top of a service's stack (`requested_module_type`) --, so the line is an
/// `include` of each type.
fn included(words: &[String], libpam: Libpam) -> Result<Option<(bool, String)>, Refusal> {
    let written = words.first().map_or("", String::as_str);
    let (silent, kind) = match written.strip_prefix('-') {
        Some(kind) => (true, kind),
        None => (false, written),
    };
    if libpam != Libpam::Debian || !kind.eq_ignore_ascii_case("@include") {
        return Ok(None);
    }
    // A line without a name names no stack: the patch reads the name
    // without asking whether there is one, so it is refused as an
    // `include` without one is.
    let stack = words.get(1).ok_or(Refusal::NoModule)?;
    if words.len() > 2 {
        return Err(Refusal::AfterStack(stack.clone()));
    }
    Ok(Some((silent, stack.clone())))
}

/// The lines of a stack, each with the line it begins at, as Linux-PAM
/// assembles them (`_pam_line_assemble`): from a line's first `#` the rest
/// is a comment; blanks and tabs before its words are passed by; a line
/// that ends in a backslash -- blanks, tabs and its newline after it aside
/// -- and holds no `#` goes on in the next, the backslash a blank; a line
/// empty of words begins none. Every line kept ends in its newline where it
/// had one: a word ends there.
///
/// # Errors
///
/// [`Refusal::Continued`] for a file that ends in a continued line.
pub fn lines(text: &str) -> Result<Vec<(usize, String)>, Error> {
    let mut out = Vec::new();
    let mut assembled: Option<(usize, String)> = None;
    let mut continued = false;
    let mut number = 0;
    for chunk in text.split_inclusive('\n') {
        number += 1;
        if chunk.contains('\0') {
            return Err(Error {
                line: number,
                why: Refusal::Nul,
            });
        }
        let kept = chunk.trim_end_matches([' ', '\t', '\n']);
        let (piece, more) = match kept.strip_suffix('\\') {
            Some(before) => (format!("{before} "), true),
            None => (chunk.to_owned(), false),
        };
        let ends = !more || piece.contains('#');
        let start = piece.trim_start_matches([' ', '\t']);
        let start = start.split('#').next().unwrap_or_default();
        if !start.is_empty() && (!ends || assembled.is_some() || !start.starts_with('\n')) {
            let (_, line) = assembled.get_or_insert_with(|| (number, String::new()));
            line.push_str(start);
        }
        continued = !ends;
        if ends && let Some(line) = assembled.take() {
            out.push(line);
        }
    }
    if continued {
        return Err(Error {
            line: number,
            why: Refusal::Continued,
        });
    }
    Ok(out)
}

/// The words of a line, as Linux-PAM splits them (`_pam_tokenize`): at
/// blanks, tabs and newlines; a word that begins with `[` runs to the first
/// `]` not written `\]`, which ends it whatever follows, and is the text
/// inside, `\]` a bracket.
///
/// # Errors
///
/// [`Refusal::Unclosed`] for a `[` without its `]`; [`Refusal::Blank`] for
/// a word that holds a carriage return, vertical tab or form feed.
pub fn words(line: &str) -> Result<Vec<String>, Refusal> {
    const DELIMITERS: [char; 3] = [' ', '\n', '\t'];
    let mut out = Vec::new();
    let mut rest = line;
    loop {
        rest = rest.trim_start_matches(DELIMITERS);
        if rest.is_empty() {
            break;
        }
        let word = if let Some(inside) = rest.strip_prefix('[') {
            let mut word = String::new();
            let mut characters = inside.char_indices();
            let mut end = None;
            while let Some((at, character)) = characters.next() {
                match character {
                    '\\' if inside[at + 1..].starts_with(']') => {
                        characters.next();
                        word.push(']');
                    }
                    ']' => {
                        end = Some(at + 1);
                        break;
                    }
                    _ => word.push(character),
                }
            }
            let end = end.ok_or(Refusal::Unclosed)?;
            rest = &inside[end..];
            word
        } else {
            let end = rest.find(DELIMITERS).unwrap_or(rest.len());
            let word = rest[..end].to_owned();
            rest = &rest[end..];
            word
        };
        if word.contains(['\r', '\u{b}', '\u{c}']) {
            return Err(Refusal::Blank(word));
        }
        out.push(word);
    }
    Ok(out)
}

/// A line's words made a rule.
fn rule(line: usize, words: &[String]) -> Result<Rule, Refusal> {
    let mut words = words.iter();
    let written = words.next().map_or("", String::as_str);
    let (silent, kind) = match written.strip_prefix('-') {
        Some(kind) => (true, kind),
        None => (false, written),
    };
    let kind = KINDS
        .into_iter()
        .find(|(word, _)| word.eq_ignore_ascii_case(kind))
        .map(|(_, kind)| kind)
        .ok_or_else(|| Refusal::Kind(written.to_owned()))?;
    let control = words.next().ok_or(Refusal::NoControl)?;
    let target = words.next();
    let rest: Vec<String> = words.cloned().collect();
    let keyword = |word: &str| control.eq_ignore_ascii_case(word);
    let entry = if keyword("include") || keyword("substack") {
        let stack = target.ok_or(Refusal::NoModule)?.clone();
        if !rest.is_empty() {
            return Err(Refusal::AfterStack(stack));
        }
        if keyword("include") {
            Entry::Include(stack)
        } else {
            Entry::Substack(stack)
        }
    } else {
        let actions = actions(control)?;
        let path = target.ok_or(Refusal::NoModule)?.clone();
        let base = path.rsplit('/').next().unwrap_or_default();
        let stem = base.rsplit_once('.').map_or(base, |(stem, _)| stem);
        if stem.is_empty() || stem == "?" {
            return Err(Refusal::Unnamed(path));
        }
        Entry::Module {
            actions: Box::new(actions),
            path,
            arguments: rest,
        }
    };
    Ok(Rule {
        line,
        kind,
        silent,
        entry,
    })
}

/// A control's actions for every return code: a keyword's
/// (`pam_handlers.c:163-184`), or the `[code=action ...]` pairs
/// (`_pam_parse_control`), what they do not name `bad`.
fn actions(control: &str) -> Result<[Action; 32], Refusal> {
    let mut actions = [None; 32];
    let fill = |actions: &mut [Option<Action>; 32], action| {
        for slot in actions.iter_mut().filter(|slot| slot.is_none()) {
            *slot = Some(action);
        }
    };
    let keywords = [
        ("required", Action::Ok, Some(Action::Ignore), Action::Bad),
        ("requisite", Action::Ok, Some(Action::Ignore), Action::Die),
        ("optional", Action::Ok, None, Action::Ignore),
        ("sufficient", Action::Done, None, Action::Ignore),
    ];
    if let Some((_, success, ignore, rest)) = keywords
        .into_iter()
        .find(|(word, ..)| control.eq_ignore_ascii_case(word))
    {
        actions[SUCCESS] = Some(success);
        actions[NEW_AUTHTOK_REQD] = Some(success);
        if let Some(ignore) = ignore {
            actions[IGNORE] = Some(ignore);
        }
        fill(&mut actions, rest);
    } else {
        pairs(control, &mut actions)?;
        fill(&mut actions, Action::Bad);
    }
    Ok(actions.map(|action| action.unwrap_or(Action::Bad)))
}

/// The pairs of a control written as `code=action`, into `actions`.
fn pairs(control: &str, actions: &mut [Option<Action>; 32]) -> Result<(), Refusal> {
    let refused = |reason| Refusal::Control {
        control: control.to_owned(),
        reason,
    };
    let space = |text: &str| -> usize {
        text.len()
            - text
                .trim_start_matches(|c: char| c.is_ascii_whitespace())
                .len()
    };
    let mut rest = control;
    loop {
        rest = &rest[space(rest)..];
        if rest.is_empty() {
            return Ok(());
        }
        let code = CODES
            .iter()
            .chain(std::iter::once(&"default"))
            .position(|code| rest.starts_with(code))
            .ok_or_else(|| refused("expecting return value"))?;
        let name = if code == CODES.len() {
            "default"
        } else {
            CODES[code]
        };
        rest = &rest[name.len()..];
        if rest.is_empty() {
            return Err(refused("expecting return value"));
        }
        rest = &rest[space(rest)..];
        rest = rest
            .strip_prefix('=')
            .ok_or_else(|| refused("expecting '='"))?;
        rest = &rest[space(rest)..];
        if rest.is_empty() {
            return Err(refused("expecting action"));
        }
        let words = [
            ("ignore", Action::Ignore),
            ("ok", Action::Ok),
            ("done", Action::Done),
            ("bad", Action::Bad),
            ("die", Action::Die),
            ("reset", Action::Reset),
        ];
        let action = if let Some((word, action)) =
            words.into_iter().find(|(word, _)| rest.starts_with(word))
        {
            rest = &rest[word.len()..];
            action
        } else {
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 {
                return Err(refused("expecting jump number"));
            }
            let jump: u32 = rest[..digits]
                .parse()
                .ok()
                .filter(|jump| i32::try_from(*jump).is_ok())
                .ok_or_else(|| refused("expecting smaller jump number"))?;
            if jump == 0 {
                return Err(refused("expecting non-zero"));
            }
            rest = &rest[digits..];
            Action::Jump(jump)
        };
        if code == CODES.len() {
            for slot in actions.iter_mut().filter(|slot| slot.is_none()) {
                *slot = Some(action);
            }
        } else {
            actions[code] = Some(action);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Action, CODES, Entry, Error, Kind, Libpam, Refusal, Rule, directories, lines, read, words,
    };

    fn joined(text: &str) -> Vec<(usize, String)> {
        lines(text).expect("assembled")
    }

    fn line(number: usize, text: &str) -> (usize, String) {
        (number, text.to_owned())
    }

    /// Verifies: REQ-IMAGE-329. Technique: partition -- each libpam, and
    /// the vendor's directory given. Oracle: specification. Linux-PAM's
    /// stacks are in `/etc/pam.d`, `/usr/lib/pam.d` and the `pam.d` of the
    /// vendor's directory it is built with, in that order, the last made
    /// from the directory given; Debian's in the first two alone, whatever
    /// directory is given. Held to: Linux-PAM 1.7.4's `pam_private.h:28-36`,
    /// and the strings of Debian's `libpam.so.0` of libpam0g 1.7.0-5, which
    /// name `/etc/pam.d/%s` and `/usr/lib/pam.d/%s` and no vendor's.
    #[test]
    fn stacks_are_where_each_libpam_reads_them_in_its_order() {
        assert_eq!(
            directories(Libpam::Linux, "/usr/share/pam"),
            ["/etc/pam.d", "/usr/lib/pam.d", "/usr/share/pam/pam.d"]
        );
        assert_eq!(directories(Libpam::Linux, "/v")[2], "/v/pam.d");
        for vendor in ["/usr/share/pam", "/v"] {
            assert_eq!(
                directories(Libpam::Debian, vendor),
                ["/etc/pam.d", "/usr/lib/pam.d"]
            );
        }
    }

    /// Verifies: REQ-IMAGE-329. Technique: partition. Oracle: specification.
    /// Lines are assembled as Linux-PAM assembles them: a comment from the
    /// first `#` anywhere; a backslash at a line's end -- blanks after it
    /// aside -- a blank that continues it into the next, unless the line
    /// holds a `#`; a blank or comment line ends a continued one; blanks and
    /// tabs before the words passed by. Held to: Linux-PAM 1.7.4's
    /// `pam_line.c:108-245`.
    #[test]
    fn lines_are_assembled_as_linux_pam_assembles_them() {
        assert_eq!(
            joined("auth optional \\\n  pam_x.so a#b\n# c\n\n  \t\n"),
            [line(1, "auth optional  pam_x.so a")]
        );
        assert_eq!(
            joined("auth optional \\  \n\nsession required pam_y.so\n"),
            [
                line(1, "auth optional  \n"),
                line(3, "session required pam_y.so\n")
            ]
        );
        assert_eq!(
            joined("auth optional \\\n# a comment\n/bin/sh -c x\n"),
            [line(1, "auth optional  "), line(3, "/bin/sh -c x\n")]
        );
        // A line with a `#` never continues, its backslash a blank.
        assert_eq!(
            joined("auth optional pam_x.so # c \\\nsession required pam_y.so"),
            [
                line(1, "auth optional pam_x.so "),
                line(2, "session required pam_y.so")
            ]
        );
        // A continued line of no words begins none, and one continued
        // into a blank line is lost.
        assert_eq!(
            joined("\\\nauth required pam_x.so\n"),
            [line(2, "auth required pam_x.so\n")]
        );
        assert_eq!(
            joined("  \\\n\nauth required pam_x.so"),
            [line(3, "auth required pam_x.so")]
        );
        assert_eq!(joined(""), []);
        assert_eq!(
            lines("auth required pam_x.so \\"),
            Err(Error {
                line: 1,
                why: Refusal::Continued
            })
        );
        assert_eq!(
            lines("auth required \\\npam_x.so \\\n"),
            Err(Error {
                line: 2,
                why: Refusal::Continued
            })
        );
    }

    /// Verifies: REQ-IMAGE-329. Technique: partition. Oracle: specification.
    /// Words split at blanks, tabs and newlines; a word in square brackets
    /// whole, `\]` a bracket in it and every other backslash kept, ending at
    /// its `]` whatever follows. Held to: `pam_misc.c:49-108`.
    #[test]
    fn words_are_split_as_linux_pam_splits_them() {
        assert_eq!(
            words("auth [success=1 a=\\]b] pam_exec.so /bin/sh"),
            Ok(["auth", "success=1 a=]b", "pam_exec.so", "/bin/sh"]
                .map(str::to_owned)
                .to_vec())
        );
        assert_eq!(
            words("[a]b a[b c] [x\\y]"),
            Ok(["a", "b", "a[b", "c]", "x\\y"].map(str::to_owned).to_vec())
        );
        assert_eq!(words("auth [open end"), Err(Refusal::Unclosed));
        assert_eq!(
            words("auth required pam_x.so\r"),
            Err(Refusal::Blank("pam_x.so\r".to_owned()))
        );
    }

    /// Verifies: REQ-IMAGE-329. Technique: partition. Oracle: specification.
    /// Every rule's type, control and module, the four keywords' actions as
    /// Linux-PAM sets them, a bracketed control with `default`, includes and
    /// substacks, and whether each stack bears its module's absence: where
    /// `module_unknown` is ignored, never by the `-` alone. Held to:
    /// `pam_handlers.c:117-233`, `pam_dispatch.c:102-104`.
    #[test]
    fn each_rule_says_its_module_and_whether_its_stack_bears_the_module_s_absence() {
        let stack = read(
            "auth [success=1 default=ignore] pam_unix.so nullok\n\
             -session optional pam_gnome_keyring.so auto_start\n\
             -auth required pam_fingerprint.so\n\
             AUTH Sufficient /usr/lib/security/pam_x.so\n\
             session [module_unknown=ignore default=bad] pam_y.so\n\
             account requisite pam_z.so\n\
             password include common-password\n\
             session substack common-session\n",
            Libpam::Linux,
        )
        .expect("read");
        let borne: Vec<(Option<&str>, bool, bool)> = stack
            .rules
            .iter()
            .map(|rule| (rule.module(), rule.silent, rule.absence_borne()))
            .collect();
        assert_eq!(
            borne,
            [
                (Some("pam_unix.so"), false, true),
                (Some("pam_gnome_keyring.so"), true, true),
                (Some("pam_fingerprint.so"), true, false),
                (Some("/usr/lib/security/pam_x.so"), false, true),
                (Some("pam_y.so"), false, true),
                (Some("pam_z.so"), false, false),
                (None, false, false),
                (None, false, false),
            ]
        );
        let Rule {
            kind, entry, line, ..
        } = &stack.rules[0];
        assert_eq!((*kind, *line), (Kind::Auth, 1));
        let Entry::Module {
            actions, arguments, ..
        } = entry
        else {
            panic!("a module");
        };
        assert_eq!(arguments, &["nullok".to_owned()]);
        assert_eq!(actions[0], Action::Jump(1));
        assert!(actions[1..].iter().all(|action| *action == Action::Ignore));
        let required = read("auth required pam_x.so", Libpam::Linux).expect("read");
        let Entry::Module { actions, .. } = &required.rules[0].entry else {
            panic!("a module");
        };
        for (code, action) in CODES.iter().zip(actions.iter()) {
            let want = match *code {
                "success" | "new_authtok_reqd" => Action::Ok,
                "ignore" => Action::Ignore,
                _ => Action::Bad,
            };
            assert_eq!(*action, want, "{code}");
        }
        assert_eq!(
            stack.rules[6].entry,
            Entry::Include("common-password".to_owned())
        );
        assert_eq!(
            stack.rules[7].entry,
            Entry::Substack("common-session".to_owned())
        );
        // A control written without brackets is read as one with them; a
        // later pair overrides `default`, which sets only what is unset.
        let pairs = read(
            "auth success=okdefault=die pam_x.so\nauth [default=reset success=done] pam_x.so",
            Libpam::Linux,
        )
        .expect("read");
        let actions = |at: usize| match &pairs.rules[at].entry {
            Entry::Module { actions, .. } => (actions[0], actions[28]),
            _ => panic!("a module"),
        };
        assert_eq!(actions(0), (Action::Ok, Action::Die));
        assert_eq!(actions(1), (Action::Done, Action::Reset));
    }

    /// Verifies: REQ-IMAGE-329. Technique: partition, boundary. Oracle: specification.
    /// Every line Linux-PAM installs failing, every control it cannot read,
    /// every file it refuses and what it reads otherwise than written is
    /// refused at its line, a minimal input each (the research's rows 4, 6,
    /// 7, 10-14, 18, 21, and 5 and the words after an include, which PAM
    /// passes by); a jump of 2147483647 is read where 2147483648 is
    /// refused. Held to: `pam_handlers.c:117-233`, `:577-602`;
    /// `pam_misc.c:252-355`.
    #[test]
    fn every_rule_linux_pam_refuses_or_makes_fail_is_refused() {
        let control = |control: &str, reason| Refusal::Control {
            control: control.to_owned(),
            reason,
        };
        refuses([
            (
                "acount required pam_x.so",
                (1, Refusal::Kind("acount".to_owned())),
            ),
            ("- required pam_x.so", (1, Refusal::Kind("-".to_owned()))),
            (
                "--auth required pam_x.so",
                (1, Refusal::Kind("--auth".to_owned())),
            ),
            (
                "@include common-auth",
                (1, Refusal::Kind("@include".to_owned())),
            ),
            ("\nauth", (2, Refusal::NoControl)),
            (
                "auth requird pam_x.so",
                (1, control("requird", "expecting return value")),
            ),
            (
                "auth [success=okay] pam_x.so",
                (1, control("success=okay", "expecting return value")),
            ),
            (
                "auth [success=0] pam_x.so",
                (1, control("success=0", "expecting non-zero")),
            ),
            (
                "auth [Success=ok] pam_x.so",
                (1, control("Success=ok", "expecting return value")),
            ),
            (
                "auth [success] pam_x.so",
                (1, control("success", "expecting return value")),
            ),
            (
                "auth [success ok] pam_x.so",
                (1, control("success ok", "expecting '='")),
            ),
            (
                "auth [success=] pam_x.so",
                (1, control("success=", "expecting action")),
            ),
            (
                "auth [success=x] pam_x.so",
                (1, control("success=x", "expecting jump number")),
            ),
            (
                "auth [success=2147483648] pam_x.so",
                (
                    1,
                    control("success=2147483648", "expecting smaller jump number"),
                ),
            ),
        ]);
        assert!(read("auth [success=2147483647] pam_x.so", Libpam::Linux).is_ok());
        assert!(read("auth [] pam_x.so", Libpam::Linux).is_ok());
    }

    /// Verifies: REQ-IMAGE-329. Technique: partition, boundary. Oracle: specification.
    /// The modules and stacks Linux-PAM cannot name, and the blanks and
    /// bytes it reads otherwise than written, are refused at their line.
    /// Held to: `pam_handlers.c:577-602`; `pam_misc.c:252-355`.
    #[test]
    fn every_module_linux_pam_cannot_name_is_refused() {
        refuses([
            ("auth required", (1, Refusal::NoModule)),
            ("auth [success=ok pam_x.so", (1, Refusal::Unclosed)),
            ("auth include", (1, Refusal::NoModule)),
            (
                "auth include common-auth extra",
                (1, Refusal::AfterStack("common-auth".to_owned())),
            ),
            (
                "auth required /lib/security/.so",
                (1, Refusal::Unnamed("/lib/security/.so".to_owned())),
            ),
            ("auth required ?", (1, Refusal::Unnamed("?".to_owned()))),
            (
                "auth required dir/",
                (1, Refusal::Unnamed("dir/".to_owned())),
            ),
            ("auth required .x", (1, Refusal::Unnamed(".x".to_owned()))),
            (
                "auth required ?.so",
                (1, Refusal::Unnamed("?.so".to_owned())),
            ),
            (
                "auth required pam_x.so\r\n",
                (1, Refusal::Blank("pam_x.so\r".to_owned())),
            ),
            ("auth required pam_x.so \\", (1, Refusal::Continued)),
            (
                "auth required pam_x.so\0 \\\nsession required pam_y.so",
                (1, Refusal::Nul),
            ),
        ]);
        // The name is what is before the last dot.
        assert!(read("auth required x/.so.y", Libpam::Linux).is_ok());
    }

    /// Verifies: REQ-IMAGE-329. Technique: partition, boundary. Oracle: specification.
    /// Debian's libpam reads `@include` and a stack's name, in any case and
    /// after a `-`, as an `include` of that stack for each type, at the
    /// line; a stack it reads otherwise is read alike; a line without the
    /// name, or with words after it, is refused as an `include`'s is; and
    /// Linux-PAM as released refuses the type. Held to: Debian's pam
    /// 1.7.0-5, `debian/patches/031_pam_include` on `pam_handlers.c`.
    #[test]
    fn debian_s_include_is_an_include_of_each_type() {
        let text = "auth required pam_x.so\n@include common-auth\n-@INCLUDE /etc/pam.d/other\n";
        let stack = read(text, Libpam::Debian).expect("read");
        let included: Vec<(usize, Kind, bool, &Entry)> = stack.rules[1..]
            .iter()
            .map(|rule| (rule.line, rule.kind, rule.silent, &rule.entry))
            .collect();
        let include = |name: &str| Entry::Include(name.to_owned());
        let (common, other) = (include("common-auth"), include("/etc/pam.d/other"));
        assert_eq!(
            included,
            [
                (2, Kind::Auth, false, &common),
                (2, Kind::Account, false, &common),
                (2, Kind::Password, false, &common),
                (2, Kind::Session, false, &common),
                (3, Kind::Auth, true, &other),
                (3, Kind::Account, true, &other),
                (3, Kind::Password, true, &other),
                (3, Kind::Session, true, &other),
            ]
        );
        assert_eq!(
            read("auth required pam_x.so", Libpam::Debian),
            read("auth required pam_x.so", Libpam::Linux)
        );
        for (text, why) in [
            ("@include", Refusal::NoModule),
            (
                "@include common-auth extra",
                Refusal::AfterStack("common-auth".to_owned()),
            ),
            (
                "@includes common-auth",
                Refusal::Kind("@includes".to_owned()),
            ),
        ] {
            assert_eq!(
                read(text, Libpam::Debian),
                Err(Error { line: 1, why }),
                "{text:?}"
            );
        }
        assert_eq!(
            read(text, Libpam::Linux),
            Err(Error {
                line: 2,
                why: Refusal::Kind("@include".to_owned())
            })
        );
    }

    /// Each text refused at its line, for its reason.
    fn refuses<const N: usize>(rows: [(&str, (usize, Refusal)); N]) {
        for (text, (line, why)) in rows {
            assert_eq!(
                read(text, Libpam::Linux),
                Err(Error { line, why }),
                "{text:?}"
            );
        }
    }
}
