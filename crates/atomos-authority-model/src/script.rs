// SPDX-License-Identifier: Apache-2.0

//! A package's polkit rules, `/usr/share/polkit-1/rules.d/*.rules`, read at
//! build and translated into the authority's declarative rules -- where
//! they are one of the declarative forms, and refused otherwise. There is
//! no rule engine and no JavaScript at run time (decision 0297 point 4):
//! the rules Debian's packages ship use action identifiers, a user, a
//! group, `local` and `active` alone (trusteddialog section 5.2), and
//! those are read here as the data they are.
//!
//! The one form read, a statement after another:
//!
//! ```js
//! polkit.addRule(function(action, subject) {
//!     if ((action.id == "org.example.a" || action.id.indexOf("org.example.b.") == 0) &&
//!         subject.user == "example" && subject.local && subject.active) {
//!         return polkit.Result.YES;
//!     }
//! });
//! ```
//!
//! -- each `if` a condition of `||`, `&&` and parentheses over the atoms
//! `<action>.id == "..."`, `<action>.id.indexOf("...") == 0`,
//! `<subject>.user == "..."`, `<subject>.isInGroup("...")`,
//! `<subject>.local` and `<subject>.active` (each `==` may be `===`, and
//! `local` and `active` may be compared `== true`), its body one `return
//! polkit.Result.<RESULT>;`, braced or not. Comments of both kinds are
//! passed over. Anything else -- `addAdminRule`, which would name
//! administrators the signed list does not, a negation, a variable, a
//! call of any other function, a string with an escape -- refuses the
//! file, so that the build fails rather than drop a rule's meaning.
//!
//! A condition is translated into its disjunctive normal form: each
//! conjunction one [`Translated`] rule, which names exactly one action or
//! one prefix of actions, at most one user and at most one group. A
//! conjunction for every action is refused.

use std::collections::BTreeSet;

use crate::action::{self, Implicit};

/// The longest a rules file may be: Debian's are under 2 KiB.
pub const LONGEST: usize = 64 * 1024;

/// The most rules a file's conditions may translate into.
pub const MOST: usize = 256;

/// The deepest parentheses may nest in a condition.
pub const DEEPEST: usize = 32;

/// A rule as a file declares it: its accounts named, not yet resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Translated {
    /// The action, or the beginning of the actions' identifiers.
    pub action: String,
    /// Whether `action` is a beginning.
    pub prefix: bool,
    /// The subject's user, by name.
    pub user: Option<String>,
    /// A group the subject is in, by name.
    pub group: Option<String>,
    /// Whether the subject is in a local session.
    pub local: bool,
    /// Whether the subject's session is the active one.
    pub active: bool,
    /// What the subject is answered.
    pub implicit: Implicit,
}

atomos_error::error! {
    /// Why a rules file is not translated.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// More than [`LONGEST`] bytes.
        #[error("it is longer than the {LONGEST} bytes a rules file may be")]
        Long,
        /// No UTF-8.
        #[error("it is no UTF-8")]
        Encoding,
        /// A comment that does not end.
        #[error("a comment at byte {0} does not end")]
        Comment(usize),
        /// A string with an escape, or one that does not end.
        #[error("a string at byte {0} has an escape or does not end")]
        String(usize),
        /// A character the declarative forms do not use.
        #[error("byte {0} holds a character no declarative form uses")]
        Character(usize),
        /// Something else than a declarative form, where it stands.
        #[error("{found} at byte {at}, where a declarative form has {expected}")]
        Form {
            /// Where.
            at: usize,
            /// What stands there, its first characters.
            found: String,
            /// What a declarative form has there.
            expected: &'static str,
        },
        /// A result that is none of polkit's.
        #[error("polkit.Result.{0} is none of polkit's results")]
        Result(String),
        /// A conjunction that does not name one action or one prefix, or names
        /// two users or two groups.
        #[error("a condition does not name exactly one action, or names two users or two groups")]
        Unnamed,
        /// An action named that is no identifier.
        #[error("{0:?} is no action's identifier, nor the beginning of one")]
        Identifier(String),
        /// More than [`MOST`] rules.
        #[error("its conditions make more than the {MOST} rules a file may")]
        Many,
        /// Parentheses deeper than [`DEEPEST`].
        #[error("parentheses at byte {0} nest deeper than the {DEEPEST} a condition may")]
        Deep(usize),
        /// A `NOT_HANDLED` before another statement of its function: polkit
        /// leaves the function there, past the statements after it, which a
        /// translation into rules would let answer.
        #[error("polkit.Result.NOT_HANDLED at byte {0} is not its function's last statement")]
        Unhandled(usize),
    }
}

/// A token of the declarative forms, and where it began.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    /// A name, `polkit`, `action`, `id`.
    Name(String),
    /// A string's text.
    Text(String),
    /// `0`.
    Zero,
    /// One of `( ) { } ; , .`, or `==`, `===`, `&&`, `||`.
    Punctuation(&'static str),
}

impl Token {
    /// How it reads in an error.
    fn said(&self) -> String {
        match self {
            Self::Name(name) => format!("`{}`", name.chars().take(32).collect::<String>()),
            Self::Text(text) => format!("{:?}", text.chars().take(32).collect::<String>()),
            Self::Zero => "`0`".to_owned(),
            Self::Punctuation(punctuation) => format!("`{punctuation}`"),
        }
    }
}

/// The punctuation the forms use, the longest first.
const PUNCTUATION: [&str; 11] = ["===", "==", "&&", "||", "(", ")", "{", "}", ";", ",", "."];

/// The tokens of `text`, each with the byte it began at, up to the first
/// that is none of the forms', and why that one is not: so that a file is
/// refused where its form first departs, a call of another function by
/// that function's name rather than by a character in its arguments.
fn tokens(text: &str) -> (Vec<(usize, Token)>, Option<Error>) {
    let mut out = Vec::new();
    let broken = tokenised(text, &mut out).err();
    (out, broken)
}

/// Every token of `text` added to `out`, until one is none.
fn tokenised(text: &str, out: &mut Vec<(usize, Token)>) -> Result<(), Error> {
    let bytes = text.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        let rest = &text[at..];
        let byte = bytes[at];
        if byte.is_ascii_whitespace() {
            at += 1;
        } else if rest.starts_with("//") {
            at += rest.find('\n').unwrap_or(rest.len());
        } else if let Some(body) = rest.strip_prefix("/*") {
            // Past the opening, so that `/*/` opens a comment and ends none.
            at += body.find("*/").ok_or(Error::Comment(at))? + 4;
        } else if byte == b'"' || byte == b'\'' {
            let end = rest[1..]
                .find(|character| {
                    character == byte as char || character == '\\' || character == '\n'
                })
                .filter(|end| rest.as_bytes()[1 + end] == byte)
                .ok_or(Error::String(at))?;
            out.push((at, Token::Text(rest[1..=end].to_owned())));
            at += end + 2;
        } else if byte.is_ascii_alphabetic() || byte == b'_' {
            let end = rest
                .find(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
                .unwrap_or(rest.len());
            out.push((at, Token::Name(rest[..end].to_owned())));
            at += end;
        } else if byte == b'0'
            && !rest[1..].starts_with(|character: char| character.is_ascii_digit())
        {
            out.push((at, Token::Zero));
            at += 1;
        } else if let Some(punctuation) = PUNCTUATION
            .iter()
            .find(|punctuation| rest.starts_with(**punctuation))
        {
            out.push((at, Token::Punctuation(punctuation)));
            at += punctuation.len();
        } else {
            return Err(Error::Character(at));
        }
    }
    Ok(())
}

/// An atom of a condition.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Atom {
    /// The action, `prefix` where its identifier is to begin so.
    Action {
        /// The identifier, or its beginning.
        identifier: String,
        /// Whether it is a beginning.
        prefix: bool,
    },
    /// The subject's user.
    User(String),
    /// A group of the subject's.
    Group(String),
    /// The subject in a local session.
    Local,
    /// The subject in the active session.
    Active,
}

/// A condition in disjunctive normal form: any of its conjunctions.
type Condition = Vec<Vec<Atom>>;

/// A reader of tokens.
struct Reader {
    /// The tokens.
    tokens: Vec<(usize, Token)>,
    /// Why the text after the last token is no token, where it is not.
    broken: Option<Error>,
    /// The next one's index.
    next: usize,
    /// Where the text ends, for an error at its end.
    end: usize,
}

impl Reader {
    /// Where the next token begins, or the text ends.
    fn at(&self) -> usize {
        self.tokens.get(self.next).map_or(self.end, |(at, _)| *at)
    }

    /// The next token, without taking it.
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.next).map(|(_, token)| token)
    }

    /// An error at the next token: `expected` was. Past the last token,
    /// why the text there is no token, where it is not.
    fn expected(&self, expected: &'static str) -> Error {
        match (self.tokens.get(self.next), &self.broken) {
            (Some((at, token)), _) => Error::Form {
                at: *at,
                found: token.said(),
                expected,
            },
            (None, Some(broken)) => broken.clone(),
            (None, None) => Error::Form {
                at: self.end,
                found: "the end".to_owned(),
                expected,
            },
        }
    }

    /// The next token, where it is `wanted`.
    fn take(&mut self, wanted: &Token, expected: &'static str) -> Result<(), Error> {
        if self.peek() == Some(wanted) {
            self.next += 1;
            Ok(())
        } else {
            Err(self.expected(expected))
        }
    }

    /// The punctuation `wanted`.
    fn punctuation(&mut self, wanted: &'static str) -> Result<(), Error> {
        self.take(&Token::Punctuation(wanted), wanted)
    }

    /// The name `wanted`.
    fn word(&mut self, wanted: &'static str) -> Result<(), Error> {
        self.take(&Token::Name(wanted.to_owned()), wanted)
    }

    /// Whether the next token is the punctuation `wanted`, taken if so.
    fn taken(&mut self, wanted: &'static str) -> bool {
        let found = self.peek() == Some(&Token::Punctuation(wanted));
        if found {
            self.next += 1;
        }
        found
    }

    /// A name, any.
    fn name(&mut self) -> Result<String, Error> {
        match self.peek() {
            Some(Token::Name(name)) => {
                let name = name.clone();
                self.next += 1;
                Ok(name)
            }
            _ => Err(self.expected("a name")),
        }
    }

    /// A string's text.
    fn text(&mut self) -> Result<String, Error> {
        match self.peek() {
            Some(Token::Text(text)) => {
                let text = text.clone();
                self.next += 1;
                Ok(text)
            }
            _ => Err(self.expected("a string")),
        }
    }

    /// `==` or `===`.
    fn equals(&mut self) -> Result<(), Error> {
        if self.taken("==") || self.taken("===") {
            Ok(())
        } else {
            Err(self.expected("== or ==="))
        }
    }
}

/// The rules `file`, a rules file's bytes, translates into, in its order.
///
/// # Errors
///
/// [`Error`]: no UTF-8, longer than its bound, or anything that is no
/// declarative form.
pub fn read(file: &[u8]) -> Result<Vec<Translated>, Error> {
    if file.len() > LONGEST {
        return Err(Error::Long);
    }
    let text = std::str::from_utf8(file).map_err(|_| Error::Encoding)?;
    let (tokens, broken) = tokens(text);
    let mut reader = Reader {
        tokens,
        broken,
        next: 0,
        end: text.len(),
    };
    let mut rules = Vec::new();
    while reader.peek().is_some() {
        reader.word("polkit")?;
        reader.punctuation(".")?;
        reader.word("addRule")?;
        reader.punctuation("(")?;
        reader.word("function")?;
        reader.punctuation("(")?;
        let action = reader.name()?;
        reader.punctuation(",")?;
        let subject = reader.name()?;
        reader.punctuation(")")?;
        reader.punctuation("{")?;
        while !reader.taken("}") {
            reader.word("if")?;
            reader.punctuation("(")?;
            let condition = disjunction(&mut reader, &action, &subject, 0)?;
            reader.punctuation(")")?;
            let braced = reader.taken("{");
            reader.word("return")?;
            reader.word("polkit")?;
            reader.punctuation(".")?;
            reader.word("Result")?;
            reader.punctuation(".")?;
            let said = reader.at();
            let result = reader.name()?;
            reader.punctuation(";")?;
            if braced {
                reader.punctuation("}")?;
            }
            let implicit = match result.as_str() {
                // Dropped, as it is where nothing follows in its function.
                "NOT_HANDLED" if reader.peek() == Some(&Token::Punctuation("}")) => None,
                "NOT_HANDLED" => return Err(Error::Unhandled(said)),
                "YES" => Some(Implicit::Yes),
                "NO" => Some(Implicit::No),
                "AUTH_SELF" => Some(Implicit::AuthSelf),
                "AUTH_SELF_KEEP" => Some(Implicit::AuthSelfKeep),
                "AUTH_ADMIN" => Some(Implicit::AuthAdmin),
                "AUTH_ADMIN_KEEP" => Some(Implicit::AuthAdminKeep),
                _ => return Err(Error::Result(result.chars().take(32).collect())),
            };
            for conjunction in condition {
                let rule = translated(&conjunction, implicit)?;
                rules.extend(rule);
                if rules.len() > MOST {
                    return Err(Error::Many);
                }
            }
        }
        reader.punctuation(")")?;
        reader.punctuation(";")?;
    }
    match reader.broken {
        Some(broken) => Err(broken),
        None => Ok(rules),
    }
}

/// The rule `conjunction` makes, answering `implicit`; none where the
/// rule does not handle it.
fn translated(
    conjunction: &[Atom],
    implicit: Option<Implicit>,
) -> Result<Option<Translated>, Error> {
    let mut actions = conjunction.iter().filter_map(|atom| match atom {
        Atom::Action { identifier, prefix } => Some((identifier, *prefix)),
        _ => None,
    });
    let users: BTreeSet<&String> = conjunction
        .iter()
        .filter_map(|atom| match atom {
            Atom::User(user) => Some(user),
            _ => None,
        })
        .collect();
    let groups: BTreeSet<&String> = conjunction
        .iter()
        .filter_map(|atom| match atom {
            Atom::Group(group) => Some(group),
            _ => None,
        })
        .collect();
    let (Some((identifier, prefix)), None) = (actions.next(), actions.next()) else {
        return Err(Error::Unnamed);
    };
    if users.len() > 1 || groups.len() > 1 {
        return Err(Error::Unnamed);
    }
    let named = if prefix {
        identifier.strip_suffix('.').is_some_and(action::identifier)
    } else {
        action::identifier(identifier)
    };
    if !named {
        return Err(Error::Identifier(identifier.chars().take(64).collect()));
    }
    Ok(implicit.map(|implicit| Translated {
        action: identifier.clone(),
        prefix,
        user: users.first().map(|user| (*user).clone()),
        group: groups.first().map(|group| (*group).clone()),
        local: conjunction.contains(&Atom::Local),
        active: conjunction.contains(&Atom::Active),
        implicit,
    }))
}

/// A condition: conjunctions apart by `||`, inside `depth` parentheses.
fn disjunction(
    reader: &mut Reader,
    action: &str,
    subject: &str,
    depth: usize,
) -> Result<Condition, Error> {
    let mut condition = conjunction(reader, action, subject, depth)?;
    while reader.taken("||") {
        condition.extend(conjunction(reader, action, subject, depth)?);
        if condition.len() > MOST {
            return Err(Error::Many);
        }
    }
    Ok(condition)
}

/// Atoms apart by `&&`, each a parenthesised condition or an atom: the
/// product of their conjunctions; inside `depth` parentheses.
fn conjunction(
    reader: &mut Reader,
    action: &str,
    subject: &str,
    depth: usize,
) -> Result<Condition, Error> {
    let mut condition: Condition = vec![Vec::new()];
    loop {
        let opening = reader.at();
        let factor = if reader.taken("(") {
            if depth == DEEPEST {
                return Err(Error::Deep(opening));
            }
            let inner = disjunction(reader, action, subject, depth + 1)?;
            reader.punctuation(")")?;
            inner
        } else {
            vec![vec![atom(reader, action, subject)?]]
        };
        let mut product = Vec::new();
        for left in &condition {
            for right in &factor {
                product.push([left.as_slice(), right.as_slice()].concat());
                if product.len() > MOST {
                    return Err(Error::Many);
                }
            }
        }
        condition = product;
        if !reader.taken("&&") {
            return Ok(condition);
        }
    }
}

/// One atom, of the rule's `action` or `subject`.
fn atom(reader: &mut Reader, action: &str, subject: &str) -> Result<Atom, Error> {
    let start = reader.next;
    let owner = reader.name()?;
    reader.punctuation(".")?;
    let member = reader.name()?;
    match (owner == action, owner == subject, member.as_str()) {
        (true, _, "id") => {
            if reader.taken(".") {
                reader.word("indexOf")?;
                reader.punctuation("(")?;
                let identifier = reader.text()?;
                reader.punctuation(")")?;
                reader.equals()?;
                reader.take(&Token::Zero, "0")?;
                Ok(Atom::Action {
                    identifier,
                    prefix: true,
                })
            } else {
                reader.equals()?;
                Ok(Atom::Action {
                    identifier: reader.text()?,
                    prefix: false,
                })
            }
        }
        (_, true, "user") => {
            reader.equals()?;
            Ok(Atom::User(reader.text()?))
        }
        (_, true, "isInGroup") => {
            reader.punctuation("(")?;
            let group = reader.text()?;
            reader.punctuation(")")?;
            Ok(Atom::Group(group))
        }
        (_, true, "local" | "active") => {
            if reader.taken("==") || reader.taken("===") {
                reader.word("true")?;
            }
            Ok(if member == "local" {
                Atom::Local
            } else {
                Atom::Active
            })
        }
        _ => {
            // Back to the owner, which is where the form went wrong.
            reader.next = start;
            Err(reader.expected("an action's id or a subject's user, isInGroup, local or active"))
        }
    }
}
