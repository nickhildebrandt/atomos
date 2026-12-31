// SPDX-License-Identifier: Apache-2.0

//! A binding's `src/raw/handles.rs` written from its `handles.list`
//! (decision 0422 section 4): an owner and a borrowed form of every C
//! object the crate hands out, so that each object is released once, by
//! the library's own function, and lent no longer than its owner lives.
//!
//! The list holds a line per C object, its columns apart by blanks:
//!
//! ```text
//! <C type> <kind> <release fn> <reference> <threads> <precondition>
//! ```
//!
//! - the C type, alone, or followed by a role after a slash where the
//!   library owns one type in two ways, each made and ended by functions
//!   of its own -- zlib's `z_stream`, inflating as `z_stream/inflate` and
//!   deflating as `z_stream/deflate`: the column, the role with it, names
//!   the handle, once, and its owner is named after both;
//! - the kind, one of three and no fourth: `object`, which the library
//!   allocates and its release function frees by its one argument -- the
//!   object's pointer, the address of a pointer it clears (`T **`, as
//!   `Esys_Finalize` and `avcodec_free_context` take it), or an untyped one
//!   (`void *`, a library's own `free`, as `Esys_Free`), as its declaration
//!   takes it (the private `Taking`);
//!   `child:<parent C type>`, which its release function releases through
//!   its parent, `(parent, child)` -- its owner holds the parent's owner, a
//!   clone where the parent counts references and else a borrow for the
//!   parent's lifetime, so that no child outlives its parent; and
//!   `value:<init fn>`, storage the owner keeps in a box of its own, at one
//!   address from its initialisation by the init function to its clearing
//!   by the release function, of a type the declarations do not hold
//!   opaque. An init that answers nothing takes the storage alone; one
//!   that answers its success flag, `value:<init fn>=<value>`, takes the
//!   value the caller wrote -- the fields the library reads before it
//!   initialises, its allocator's among them -- and the init's further
//!   arguments, and where it answers another value, the storage goes
//!   uncleared, the library having made nothing in it to clear, and the
//!   answer is the caller's; an init that answers a flag the line names
//!   no success value of is refused, since the release would clear
//!   storage never initialised;
//! - the reference function, `-` for none, `<fn>` for one the owner's
//!   `Clone` takes a further reference by, `atomic:<fn>` for one whose
//!   count the library makes atomic, which the reference function of a
//!   handle that goes to another thread, `Send` or `Send+Sync`, must be;
//!   where it answers an integer, its success flag, the line names the
//!   value it answers on success, `<fn>=<value>`;
//! - the threads, `-`, `Send` or `Send+Sync`, and the precondition id that
//!   cites the library's word for them, `-` where the threads are.
//!
//! The lines are sorted by bytes by their first column, each once, as
//! `bindings.list`'s symbols are ([`super::generator::listed`]). Every type
//! and function a line names is one the crate's generated `ffi.rs`
//! declares, each function taking as many arguments as its role gives it
//! -- a fallible init at least the storage; a child's parent is an object
//! or a value of another line, named by that line's first column, and
//! goes to no more threads than its child. A line that breaks a rule is
//! refused, naming the line and the rule ([`Error`]).
//!
//! Each owner and borrowed form is named after its C type in Rust's form
//! ([`rust_name`]), and its role's after it; the module's `unsafe` comments name the binding's own
//! precondition of a foreign object ([`super::Binding::precondition`]) and
//! the thread verdicts the line's; a test of the module holds every verdict
//! at compile time. A verdict the list does not give is held by
//! construction: an owner holds a `NonNull`, which is neither `Send` nor
//! `Sync`.

use std::collections::{BTreeMap, BTreeSet};

use super::Binding;
use super::annotation;

/// The list, under its crate.
pub const LIST: &str = "handles.list";

/// The module written from it, under its crate.
pub const HANDLES: &str = "src/raw/handles.rs";

/// Why a line of the list is refused, and which.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("handles.list, line {line}: {refusal}")]
pub struct Error {
    /// The line, counted from one.
    pub line: usize,
    /// What it breaks.
    pub refusal: Refusal,
}

/// The rule a line of the list breaks.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// Not six columns.
    #[error(
        "it has {found} columns, where a handle's line has six: <C type> <kind> <release fn> \
         <reference> <threads> <precondition>"
    )]
    Columns {
        /// How many it has.
        found: usize,
    },
    /// A kind of none of the three.
    #[error(
        "it names the kind {kind:?}: a handle is an `object`, a `child:<parent C type>` or a \
         `value:<init fn>`, and no fourth (decision 0422 section 4.1)"
    )]
    Kind {
        /// The kind it names.
        kind: String,
    },
    /// Threads of none of the three.
    #[error("it names the threads {threads:?}: a handle's are `-`, `Send` or `Send+Sync`")]
    Threads {
        /// The threads it names.
        threads: String,
    },
    /// A thread verdict without the precondition that cites it.
    #[error(
        "it makes its handle {threads} with no precondition id that cites the library's word \
         for it (decision 0422 section 4.3)"
    )]
    Uncited {
        /// The threads it names.
        threads: &'static str,
    },
    /// A precondition id for no thread verdict.
    #[error(
        "it cites {precondition} for no thread verdict: a handle that is neither `Send` nor \
         `Sync` names `-`"
    )]
    Cited {
        /// The id it names.
        precondition: String,
    },
    /// A precondition that is no id.
    #[error("it names {precondition:?} as its precondition, which is no id of the form PREFIX-n")]
    Unnamed {
        /// What it names.
        precondition: String,
    },
    /// A reference function's success value that is no integer.
    #[error("it names {value:?} as the success value of {function}, which is no integer")]
    Flag {
        /// The function.
        function: String,
        /// The value it names.
        value: String,
    },
    /// Out of order, or a type named twice.
    #[error(
        "{c_type} is out of place: the lines are sorted by bytes by their first column, the C \
         type with its role, each once"
    )]
    Unsorted {
        /// The line's type.
        c_type: String,
    },
    /// A type or function the generated declarations do not declare.
    #[error("it names the {what} {name}, which src/raw/ffi.rs does not declare")]
    Undeclared {
        /// A `type` or a `function`.
        what: &'static str,
        /// Its name.
        name: String,
    },
    /// A function taking another number of arguments than its role.
    #[error(
        "{function} takes {takes} arguments, where the {role} function of {kind} takes {wants}"
    )]
    Arity {
        /// The function.
        function: String,
        /// How many it takes.
        takes: usize,
        /// Its role: `release`, `init` or `reference`.
        role: &'static str,
        /// The kind of handle.
        kind: &'static str,
        /// How many the role takes.
        wants: usize,
    },
    /// A child or a value with a reference function.
    #[error(
        "it gives a {kind} the reference function {function}: only an object counts references \
         -- a child is released through its parent, which holds the count, and a value's \
         storage is its one owner's"
    )]
    Counted {
        /// The kind.
        kind: &'static str,
        /// The function.
        function: String,
    },
    /// A `Send` handle with a reference function: a clone sent away while
    /// the owner stays makes two threads use one object.
    #[error(
        "it makes its handle Send and clones it through {function}: a clone sent to another \
         thread while its owner stays is one object used from two threads at once, which only \
         a Send+Sync handle allows, so a reference function stands only on a Send+Sync line or \
         one that stays on its thread, `-` (decision 0422 section 4.3)"
    )]
    Cloned {
        /// The function.
        function: String,
    },
    /// A handle that goes to another thread, cloned through a count not
    /// cited as atomic.
    #[error(
        "it makes its handle {threads} and clones it through {function}, not marked `atomic:`: \
         clones on two threads count at once, so a handle that goes to another thread is \
         cloned only through a count the library makes atomic (decision 0422 section 4.3)"
    )]
    Unatomic {
        /// The line's threads.
        threads: &'static str,
        /// The function.
        function: String,
    },
    /// A value's init function that answers something.
    #[error(
        "its init function {function} answers {answer}: a value's init answers nothing, or its \
         success flag with the value it answers on success named, `value:<init fn>=<value>`, \
         since an init that may fail unseen would leave the release function storage never \
         initialised"
    )]
    Initialised {
        /// The function.
        function: String,
        /// What it answers.
        answer: String,
    },
    /// A value of an opaque type.
    #[error(
        "it is a value of {c_type}, which the declarations hold opaque: its storage would be \
         of no size, and C would write past it"
    )]
    Opaque {
        /// The type.
        c_type: String,
    },
    /// A reference function that answers an integer the line names no
    /// success value of.
    #[error(
        "{function} answers {answer}, its success flag, and the line names no value it \
         answers on success: <fn>=<value>"
    )]
    Unflagged {
        /// The function.
        function: String,
        /// What it answers.
        answer: String,
    },
    /// A success value for a reference function that answers no integer.
    #[error("{function} answers {answer}, yet the line names a success value for it")]
    Flagged {
        /// The function.
        function: String,
        /// What it answers.
        answer: String,
    },
    /// A reference function that answers a pointer to another type.
    #[error(
        "{function} answers {answer}, where a reference function answers the object it was \
         given, its success flag or nothing"
    )]
    Answer {
        /// The function.
        function: String,
        /// What it answers.
        answer: String,
    },
    /// A child whose parent is no line, or is itself.
    #[error("it is a child of {parent}, which {why}")]
    Parent {
        /// The parent it names.
        parent: String,
        /// Why that is no parent.
        why: &'static str,
    },
    /// A child that goes to more threads than its parent.
    #[error(
        "it is {threads} while its parent {parent} is {theirs}: a child carries its parent's \
         owner, or a borrow of it, wherever it goes"
    )]
    Wider {
        /// The child's threads.
        threads: &'static str,
        /// The parent.
        parent: String,
        /// The parent's threads.
        theirs: &'static str,
    },
    /// Two lines' Rust names alike.
    #[error("its Rust name {name} is another line's owner or borrowed form too")]
    Collision {
        /// The name.
        name: String,
    },
    /// A role that is no name.
    #[error(
        "it names the role {role:?} after its C type's slash: a role is a C identifier, one \
         slash and no more"
    )]
    Role {
        /// The role it names.
        role: String,
    },
}

/// What kind of C object a line names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind<'a> {
    /// Freed by a function of one argument.
    Object,
    /// Released through its parent.
    Child(&'a str),
    /// Storage of the owner's own, initialised by its init function, and
    /// the value that function answers on success where it answers a flag.
    Value(&'a str, Option<i64>),
}

impl Kind<'_> {
    /// The kind's word.
    fn word(self) -> &'static str {
        match self {
            Self::Object => "object",
            Self::Child(_) => "child",
            Self::Value(..) => "value",
        }
    }
}

/// Where a handle may go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Threads {
    /// Neither `Send` nor `Sync`.
    Neither,
    /// `Send`.
    Send,
    /// `Send` and `Sync`.
    SendSync,
}

impl Threads {
    /// The column's word.
    fn word(self) -> &'static str {
        match self {
            Self::Neither => "-",
            Self::Send => "Send",
            Self::SendSync => "Send+Sync",
        }
    }
}

/// A line's reference function.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Reference<'a> {
    /// Its name.
    function: &'a str,
    /// Whether the line cites its count as atomic.
    atomic: bool,
    /// The value it answers on success, where it answers an integer.
    success: Option<i64>,
}

/// What a function answers, as its declaration says.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answer {
    /// Nothing.
    Nothing,
    /// A pointer to the type named.
    Pointer(String),
    /// Any other type: an integer.
    Other(String),
}

/// A line of the list, read.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Line<'a> {
    /// Its number, counted from one.
    number: usize,
    /// Its first column, the C type with its role, which names the handle.
    named: &'a str,
    /// The C type.
    c_type: &'a str,
    /// Its role, where the column names one.
    role: Option<&'a str>,
    /// Its kind.
    kind: Kind<'a>,
    /// Its release function.
    release: &'a str,
    /// Its reference function, where it has one.
    reference: Option<Reference<'a>>,
    /// Where it may go.
    threads: Threads,
    /// The precondition that cites the threads, where they are not `-`.
    precondition: Option<&'a str>,
}

/// `refusal` of the line `number`.
fn refused<T>(number: usize, refusal: Refusal) -> Result<T, Error> {
    Err(Error {
        line: number,
        refusal,
    })
}

/// Whether `text` is a C identifier: a letter or `_`, then letters,
/// digits and `_`.
fn is_identifier(text: &str) -> bool {
    text.bytes()
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Whether `text` is a precondition id: capitals, a dash, digits.
fn is_id(text: &str) -> bool {
    text.split_once('-').is_some_and(|(prefix, number)| {
        !prefix.is_empty()
            && prefix.bytes().all(|byte| byte.is_ascii_uppercase())
            && !number.is_empty()
            && number.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// The kind column of the line `number`, read: an object, a child of its
/// parent, or a value its init makes, with the init's success where the
/// line names one.
fn kind_of(number: usize, kind: &str) -> Result<Kind<'_>, Error> {
    match kind.split_once(':') {
        None if kind == "object" => Ok(Kind::Object),
        Some(("child", parent)) if !parent.is_empty() => Ok(Kind::Child(parent)),
        Some(("value", init)) if !init.is_empty() => match init.split_once('=') {
            None => Ok(Kind::Value(init, None)),
            Some((init, value)) => match value.parse::<i64>() {
                Ok(value) if !init.is_empty() => Ok(Kind::Value(init, Some(value))),
                Ok(_) => refused(
                    number,
                    Refusal::Kind {
                        kind: kind.to_owned(),
                    },
                ),
                Err(_) => refused(
                    number,
                    Refusal::Flag {
                        function: init.to_owned(),
                        value: value.to_owned(),
                    },
                ),
            },
        },
        _ => refused(
            number,
            Refusal::Kind {
                kind: kind.to_owned(),
            },
        ),
    }
}

/// The line `number`'s columns, read.
fn read(number: usize, text: &str) -> Result<Line<'_>, Error> {
    let columns: Vec<&str> = text.split_whitespace().collect();
    let [named, kind, release, reference, threads, precondition] = columns[..] else {
        return refused(
            number,
            Refusal::Columns {
                found: columns.len(),
            },
        );
    };
    let (c_type, role) = match named.split_once('/') {
        None => (named, None),
        Some((c_type, role)) if is_identifier(role) => (c_type, Some(role)),
        Some((_, role)) => {
            return refused(
                number,
                Refusal::Role {
                    role: role.to_owned(),
                },
            );
        }
    };
    let kind = kind_of(number, kind)?;
    let threads = match threads {
        "-" => Threads::Neither,
        "Send" => Threads::Send,
        "Send+Sync" => Threads::SendSync,
        other => {
            return refused(
                number,
                Refusal::Threads {
                    threads: other.to_owned(),
                },
            );
        }
    };
    let precondition = match (threads, precondition) {
        (Threads::Neither, "-") => None,
        (Threads::Neither, cited) => {
            return refused(
                number,
                Refusal::Cited {
                    precondition: cited.to_owned(),
                },
            );
        }
        (_, "-") => {
            return refused(
                number,
                Refusal::Uncited {
                    threads: threads.word(),
                },
            );
        }
        (_, id) if is_id(id) => Some(id),
        (_, other) => {
            return refused(
                number,
                Refusal::Unnamed {
                    precondition: other.to_owned(),
                },
            );
        }
    };
    Ok(Line {
        number,
        named,
        c_type,
        role,
        kind,
        release,
        reference: referenced(number, reference)?,
        threads,
        precondition,
    })
}

/// The reference column of the line `number`, read.
fn referenced(number: usize, column: &str) -> Result<Option<Reference<'_>>, Error> {
    if column == "-" {
        return Ok(None);
    }
    let (atomic, rest) = column
        .strip_prefix("atomic:")
        .map_or((false, column), |rest| (true, rest));
    let (function, success) = match rest.split_once('=') {
        None => (rest, None),
        Some((function, value)) => match value.parse::<i64>() {
            Ok(value) => (function, Some(value)),
            Err(_) => {
                return refused(
                    number,
                    Refusal::Flag {
                        function: function.to_owned(),
                        value: value.to_owned(),
                    },
                );
            }
        },
    };
    Ok(Some(Reference {
        function,
        atomic,
        success,
    }))
}

/// The declarations of `text`, a generated `ffi.rs`: each type's and
/// function's name, and of each function its parameters' count and its
/// answer.
#[derive(Debug, Default)]
struct Declarations {
    /// The types: structures, unions and aliases.
    types: BTreeSet<String>,
    /// The structures bindgen declares opaque, of no fields but its
    /// `_unused: [u8; 0]`.
    opaque: BTreeSet<String>,
    /// The aliases, each to the type it names.
    aliases: BTreeMap<String, String>,
    /// The functions: their parameters' count and their answer.
    functions: BTreeMap<String, (usize, Answer)>,
    /// The functions: the type of their first parameter, as bindgen and
    /// rustfmt write it.
    firsts: BTreeMap<String, String>,
    /// The functions' parameters, each its name and its type, in order.
    parameters: BTreeMap<String, Vec<(String, String)>>,
}

impl Declarations {
    /// The declarations `text` makes, as bindgen and rustfmt write them: a
    /// function's declaration, `pub fn` or `pub safe fn`, from its first
    /// line to the `;` that ends it; a structure opaque where its body is
    /// bindgen's `_unused: [u8; 0]` alone; an alias by the type after its
    /// `=`.
    fn of(text: &str) -> Self {
        let mut declarations = Self::default();
        let mut lines = text.lines();
        while let Some(line) = lines.next() {
            match annotation::item(line) {
                Some((_, kind @ ("type" | "struct" | "union"), name)) => {
                    declarations.types.insert(name.to_owned());
                    if kind == "type"
                        && let Some((_, aliased)) = line.split_once('=')
                    {
                        let aliased = aliased.trim().trim_end_matches(';').trim();
                        declarations
                            .aliases
                            .insert(name.to_owned(), aliased.to_owned());
                    }
                    let body: Vec<&str> = lines
                        .clone()
                        .map(str::trim)
                        .take_while(|field| *field != "}")
                        .collect();
                    if kind == "struct" && body == ["_unused: [u8; 0],"] {
                        declarations.opaque.insert(name.to_owned());
                    }
                }
                Some((_, "fn" | "safe", name)) => {
                    let mut signature = line.trim().to_owned();
                    while !signature.ends_with(';') {
                        let Some(next) = lines.next() else { break };
                        signature.push(' ');
                        signature.push_str(next.trim());
                    }
                    if let Some(read) = signed(&signature) {
                        declarations.functions.insert(name.to_owned(), read);
                        declarations
                            .parameters
                            .insert(name.to_owned(), parameters(&signature));
                    }
                    if let Some(first) = first_parameter(&signature) {
                        declarations.firsts.insert(name.to_owned(), first);
                    }
                }
                _ => {}
            }
        }
        declarations
    }

    /// Whether `c_type`, or the type its aliases end at, is opaque.
    fn is_opaque(&self, c_type: &str) -> bool {
        let mut named = c_type;
        for _ in 0..=self.aliases.len() {
            if self.opaque.contains(named) {
                return true;
            }
            match self.aliases.get(named) {
                Some(aliased) => named = aliased,
                None => return false,
            }
        }
        false
    }
}

/// A function's parameters' count and its answer, read from its
/// declaration `signature` on one line: the parameters between the first
/// `(` and the `)` that closes it, apart by the commas outside any bracket
/// -- an arrow's `>` closes none --, and the type after `->`, where there
/// is one.
fn signed(signature: &str) -> Option<(usize, Answer)> {
    let open = signature.find('(')?;
    let mut depth = 0_usize;
    let mut parameters = 0;
    let mut empty = true;
    let mut close = None;
    let mut before = ' ';
    for (at, character) in signature[open..].char_indices() {
        let opening = matches!(character, '(' | '[' | '<');
        let closing = matches!(character, ')' | ']') || (character == '>' && before != '-');
        before = character;
        if closing {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                close = Some(open + at);
                break;
            }
        }
        if depth == 1 && character == ',' {
            parameters += usize::from(!empty);
            empty = true;
        } else if depth >= 1 && !character.is_whitespace() {
            empty = false;
        }
        if opening {
            depth += 1;
        }
    }
    let close = close?;
    let parameters = parameters + usize::from(!empty);
    let rest = signature[close + 1..].trim().trim_end_matches(';').trim();
    let answer = match rest.strip_prefix("->").map(str::trim) {
        None => Answer::Nothing,
        Some(answer) => answer.strip_prefix("*mut ").map_or_else(
            || Answer::Other(answer.to_owned()),
            |pointee| Answer::Pointer(pointee.trim().to_owned()),
        ),
    };
    Some((parameters, answer))
}

/// The type of the first parameter of the function `signature` declares
/// on one line, its blanks as one: the text after the name's `:` and
/// before the comma or bracket that ends it, outside any bracket; none
/// where it takes none.
fn first_parameter(signature: &str) -> Option<String> {
    let open = signature.find('(')?;
    let mut depth = 0_usize;
    let mut before = ' ';
    let mut end = None;
    for (at, character) in signature[open + 1..].char_indices() {
        let closing = matches!(character, ')' | ']') || (character == '>' && before != '-');
        before = character;
        if depth == 0 && (character == ',' || character == ')') {
            end = Some(open + 1 + at);
            break;
        }
        if matches!(character, '(' | '[' | '<') {
            depth += 1;
        } else if closing {
            depth = depth.saturating_sub(1);
        }
    }
    let parameter = &signature[open + 1..end?];
    let (_, written) = parameter.split_once(':')?;
    let written = written.split_whitespace().collect::<Vec<_>>().join(" ");
    (!written.is_empty()).then_some(written)
}

/// How an object's release function takes it, as its declaration's one
/// parameter says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Taking {
    /// The object's pointer, of its type or an alias of it.
    Pointer,
    /// The address of a pointer to it, which the function clears once the
    /// object is released (`T **`).
    Address,
    /// An untyped pointer (`void *`): the library's own `free` of what it
    /// allocated.
    Untyped,
}

impl Taking {
    /// How a function whose first parameter is of the type `first` takes
    /// an object of the type `c_type`.
    fn of(first: Option<&str>, c_type: &str) -> Self {
        match first {
            Some("*mut ::core::ffi::c_void") => Self::Untyped,
            Some(first) if first == format!("*mut *mut {c_type}") => Self::Address,
            _ => Self::Pointer,
        }
    }
}

/// The parameters of the declaration `signature`, on one line and read by
/// [`signed`]: each its name and its type, as bindgen writes them, apart
/// by the commas outside any bracket.
fn parameters(signature: &str) -> Vec<(String, String)> {
    let mut read = Vec::new();
    let mut depth = 0_usize;
    let mut before = ' ';
    let mut piece = String::new();
    for character in signature.chars().skip_while(|&character| character != '(') {
        let opening = matches!(character, '(' | '[' | '<');
        let closing = matches!(character, ')' | ']') || (character == '>' && before != '-');
        before = character;
        if closing {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                break;
            }
        }
        if depth == 1 && character == ',' {
            read.push(std::mem::take(&mut piece));
        } else if depth >= 1 {
            piece.push(character);
        }
        if opening {
            depth += 1;
        }
    }
    read.push(piece);
    read.iter()
        .filter_map(|piece| {
            let (name, kind) = piece.split_once(':')?;
            Some((name.trim().to_owned(), kind.trim().to_owned()))
        })
        .collect()
}

/// `name`, a C parameter's, in Rust's form for a variable: its words
/// apart by `_` and small, a capital beginning a word -- `windowBits`
/// `window_bits`, `blockSize100k` `block_size100k`.
fn snake(name: &str) -> String {
    let mut snake = String::new();
    for character in name.chars() {
        if character.is_ascii_uppercase() {
            if !snake.is_empty() && !snake.ends_with('_') {
                snake.push('_');
            }
            snake.push(character.to_ascii_lowercase());
        } else {
            snake.push(character);
        }
    }
    snake
}

/// The owner's name of the handle `named`, a line's first column: its C
/// type in Rust's form, and its role's after it -- `z_stream/inflate`
/// `ZStreamInflate`.
fn owner_name(named: &str) -> String {
    match named.split_once('/') {
        None => rust_name(named),
        Some((c_type, role)) => rust_name(c_type) + &rust_name(role),
    }
}

/// `c_type` in Rust's form: its parts apart by `_`, each capitalised and
/// the rest small, a closing `t` part dropped -- `EVP_MD_CTX` `EvpMdCtx`,
/// `mpz_t` `Mpz`, `libinput` `Libinput`.
#[must_use]
pub fn rust_name(c_type: &str) -> String {
    let mut parts: Vec<&str> = c_type.split('_').filter(|part| !part.is_empty()).collect();
    if parts.len() > 1 && parts.last() == Some(&"t") {
        parts.pop();
    }
    parts
        .iter()
        .map(|part| {
            let small = part.to_ascii_lowercase();
            let mut characters = small.chars();
            characters.next().map_or_else(String::new, |first| {
                first.to_ascii_uppercase().to_string() + characters.as_str()
            })
        })
        .collect()
}

/// The lines of `list`, read and held to one another and to
/// `declarations`.
fn lines<'a>(list: &'a str, declarations: &Declarations) -> Result<Vec<Line<'a>>, Error> {
    let mut read_lines = Vec::new();
    for (index, text) in list.lines().enumerate() {
        let text = text.trim();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        let line = read(index + 1, text)?;
        if let Some(before) = read_lines.last().map(|before: &Line<'_>| before.named)
            && before >= line.named
        {
            return refused(
                line.number,
                Refusal::Unsorted {
                    c_type: line.named.to_owned(),
                },
            );
        }
        declared(&line, declarations)?;
        read_lines.push(line);
    }
    let mut names = BTreeSet::new();
    for line in &read_lines {
        parented(line, &read_lines)?;
        let name = owner_name(line.named);
        for name in [format!("{name}Ref"), name] {
            if !names.insert(name.clone()) {
                return refused(line.number, Refusal::Collision { name });
            }
        }
    }
    Ok(read_lines)
}

/// `line` held to `declarations`: its type declared, and each function it
/// names declared, taking the arguments its role gives it; a reference
/// function's answer the object, its success flag as the line says, or
/// nothing.
fn declared(line: &Line<'_>, declarations: &Declarations) -> Result<(), Error> {
    let undeclared = |what, name: &str| Error {
        line: line.number,
        refusal: Refusal::Undeclared {
            what,
            name: name.to_owned(),
        },
    };
    if !declarations.types.contains(line.c_type) {
        return Err(undeclared("type", line.c_type));
    }
    let kind = line.kind.word();
    let function = |name: &str, role, wants| match declarations.functions.get(name) {
        None => Err(undeclared("function", name)),
        Some((takes, _)) if *takes != wants => refused(
            line.number,
            Refusal::Arity {
                function: name.to_owned(),
                takes: *takes,
                role,
                kind,
                wants,
            },
        ),
        Some((_, answer)) => Ok(answer.clone()),
    };
    let wants = match line.kind {
        Kind::Child(_) => 2,
        Kind::Object | Kind::Value(..) => 1,
    };
    function(line.release, "release", wants)?;
    match line.kind {
        Kind::Value(init, None) => {
            valued(line, init, None, function(init, "init", 1)?, declarations)?;
        }
        Kind::Value(init, Some(success)) => {
            let answer = match declarations.functions.get(init) {
                None => return Err(undeclared("function", init)),
                Some((0, _)) => {
                    return refused(
                        line.number,
                        Refusal::Arity {
                            function: init.to_owned(),
                            takes: 0,
                            role: "init",
                            kind,
                            wants: 1,
                        },
                    );
                }
                Some((_, answer)) => answer.clone(),
            };
            valued(line, init, Some(success), answer, declarations)?;
        }
        Kind::Object | Kind::Child(_) => {}
    }
    match &line.reference {
        Some(reference) => reference_declared(line, reference, || {
            function(reference.function, "reference", 1)
        }),
        None => Ok(()),
    }
}

/// `line`'s `reference`, whose function's declared answer `answer` reads,
/// held to the line: an object's alone, never one that goes to another
/// thread alone, atomic where it is shared, and answering the object, its
/// success flag as the line says, or nothing.
fn reference_declared(
    line: &Line<'_>,
    reference: &Reference<'_>,
    answer: impl FnOnce() -> Result<Answer, Error>,
) -> Result<(), Error> {
    let kind = line.kind.word();
    if line.kind != Kind::Object {
        return refused(
            line.number,
            Refusal::Counted {
                kind,
                function: reference.function.to_owned(),
            },
        );
    }
    if line.threads == Threads::Send {
        return refused(
            line.number,
            Refusal::Cloned {
                function: reference.function.to_owned(),
            },
        );
    }
    if line.threads != Threads::Neither && !reference.atomic {
        return refused(
            line.number,
            Refusal::Unatomic {
                threads: line.threads.word(),
                function: reference.function.to_owned(),
            },
        );
    }
    let name = reference.function.to_owned();
    let flagged = |answer: String| {
        refused(
            line.number,
            Refusal::Flagged {
                function: reference.function.to_owned(),
                answer,
            },
        )
    };
    match (answer()?, reference.success) {
        (Answer::Other(_), Some(_)) | (Answer::Nothing, None) => Ok(()),
        (Answer::Other(answer), None) => refused(
            line.number,
            Refusal::Unflagged {
                function: name,
                answer,
            },
        ),
        (Answer::Pointer(pointee), None) if pointee == line.c_type => Ok(()),
        (Answer::Pointer(pointee), Some(_)) if pointee == line.c_type => {
            flagged(format!("*mut {pointee}"))
        }
        (Answer::Pointer(pointee), _) => refused(
            line.number,
            Refusal::Answer {
                function: name,
                answer: format!("*mut {pointee}"),
            },
        ),
        (Answer::Nothing, Some(_)) => flagged("nothing".to_owned()),
    }
}

/// `line`, a value initialised by `init`, which answers `answer`, the line
/// naming `success` as its value on success, held to `declarations`: its
/// init answers nothing and the line names no success value, or it answers
/// its success flag and the line names the value; and its type is not
/// opaque.
fn valued(
    line: &Line<'_>,
    init: &str,
    success: Option<i64>,
    answer: Answer,
    declarations: &Declarations,
) -> Result<(), Error> {
    let unborne = match (answer, success) {
        (Answer::Nothing, None) | (Answer::Other(_), Some(_)) => None,
        (Answer::Nothing, Some(_)) => {
            return refused(
                line.number,
                Refusal::Flagged {
                    function: init.to_owned(),
                    answer: "nothing".to_owned(),
                },
            );
        }
        (Answer::Pointer(pointee), _) => Some(format!("*mut {pointee}")),
        (Answer::Other(answer), None) => Some(answer),
    };
    if let Some(answer) = unborne {
        return refused(
            line.number,
            Refusal::Initialised {
                function: init.to_owned(),
                answer,
            },
        );
    }
    if declarations.is_opaque(line.c_type) {
        return refused(
            line.number,
            Refusal::Opaque {
                c_type: line.c_type.to_owned(),
            },
        );
    }
    Ok(())
}

/// `line`, where it is a child, held to its parent among `lines`: another
/// line's object or value, which goes to as many threads as it does or
/// more -- a borrowed parent to as many as a shared reference to it does.
fn parented(line: &Line<'_>, lines: &[Line<'_>]) -> Result<(), Error> {
    let Kind::Child(parent) = line.kind else {
        return Ok(());
    };
    let no_parent = |why| {
        refused(
            line.number,
            Refusal::Parent {
                parent: parent.to_owned(),
                why,
            },
        )
    };
    if parent == line.named {
        return no_parent("is itself");
    }
    let Some(theirs) = lines.iter().find(|other| other.named == parent) else {
        return no_parent("no line of the list names");
    };
    if let Kind::Child(_) = theirs.kind {
        return no_parent(
            "is a child itself: a child's parent is an object or a value, which its release \
             function is handed",
        );
    }
    // A child that goes to another thread takes its parent along while the
    // parent's owner may stay: as a clone of it, one object used from two
    // threads, or as a borrow of it, a shared reference. Either needs the
    // parent `Sync`.
    let needed = if line.threads == Threads::Neither {
        Threads::Neither
    } else {
        Threads::SendSync
    };
    if theirs.threads < needed {
        return refused(
            line.number,
            Refusal::Wider {
                threads: line.threads.word(),
                parent: parent.to_owned(),
                theirs: theirs.threads.word(),
            },
        );
    }
    Ok(())
}

/// The generated module's lines for `binding`.
struct Writer<'a> {
    /// The binding.
    binding: &'a Binding,
    /// The licence its crate is offered under, which the header says.
    licence: &'a str,
    /// The lines written so far.
    lines: Vec<String>,
    /// Of each function the declarations make, whether it answers a
    /// pointer.
    answers: BTreeMap<String, bool>,
    /// Of each function the declarations make, the type of its first
    /// parameter.
    firsts: BTreeMap<String, String>,
    /// Of each function the declarations make, its parameters, each its
    /// name and its type.
    parameters: BTreeMap<String, Vec<(String, String)>>,
    /// Of each function that answers neither nothing nor a pointer, the
    /// type it answers: a success flag's.
    flags: BTreeMap<String, String>,
}

impl Writer<'_> {
    /// `text`'s lines, each written as it is.
    fn push(&mut self, text: &str) {
        self.lines.extend(text.lines().map(str::to_owned));
    }

    /// The comment `// SAFETY: <text>`, wrapped at 80 columns.
    fn safety(&mut self, indent: &str, text: &str) {
        let mut line = format!("{indent}// SAFETY:");
        for word in text.split(' ') {
            if line.len() + 1 + word.len() > 80 {
                self.lines.push(line);
                line = format!("{indent}//");
            }
            line.push(' ');
            line.push_str(word);
        }
        self.lines.push(line);
    }

    /// The file's header and module documentation.
    fn header(&mut self) {
        let (name, library, licence) = (self.binding.name(), self.binding.library, self.licence);
        self.push(&format!(
            "// SPDX-License-Identifier: {licence}\n\
             //\n\
             // Generated by `cargo xtask build binding {name}` (atomos-ci's binding) from this\n\
             // crate's handles.list, over the declarations of src/raw/ffi.rs: an owner\n\
             // and a borrowed form of each C object the list names (decision 0422\n\
             // section 4).\n\
             //\n\
             // Do not edit: change handles.list and run `cargo xtask build binding {name}`.\n\
             \n\
             //! {library}'s C objects as owners: each releases its object once, by the\n\
             //! library's own function, when it is dropped, and lends it as a borrowed\n\
             //! form that cannot outlive it; `Send` and `Sync` only where the line of\n\
             //! `handles.list` cites the library's word for them (decision 0422 section\n\
             //! 4)."
        ));
    }

    /// The owner and borrowed form of `line`, `lines` holding its parent.
    fn handle(&mut self, line: &Line<'_>, lines: &[Line<'_>]) {
        let (c, name) = (line.c_type, owner_name(line.named));
        let pointer = format!("::core::ptr::NonNull<super::ffi::{c}>");
        let parent = match line.kind {
            Kind::Child(of) => Some((
                owner_name(of),
                lines
                    .iter()
                    .any(|other| other.named == of && other.reference.is_some()),
            )),
            Kind::Object | Kind::Value(..) => None,
        };
        let counted = parent.as_ref().is_some_and(|(_, counted)| *counted);
        let (generics, lifetime) = match (&parent, counted) {
            (Some(_), false) => ("<'p>", "<'_>"),
            _ => ("", ""),
        };
        let release = line.release;
        let doc = match line.kind {
            Kind::Object => format!(
                "/// An owned `{c}`: its one reference of the owner's own, released once\n\
                 /// by `{release}` when the owner is dropped."
            ),
            Kind::Child(of) => format!(
                "/// An owned `{c}` of a `{of}`: released once through its parent by\n\
                 /// `{release}` when the owner is dropped. It holds {}, so that it\n\
                 /// never outlives it.",
                if counted {
                    "a further reference of its parent"
                } else {
                    "its parent borrowed"
                }
            ),
            Kind::Value(init, _) => format!(
                "/// A `{c}`{} in storage of the owner's own, at one address from its\n\
                 /// initialisation by `{init}` to its clearing by `{release}` when the\n\
                 /// owner is dropped.",
                line.role
                    .map_or_else(String::new, |role| format!(", for its use `{role}`,"))
            ),
        };
        self.push(&doc);
        self.push(&format!(
            "#[derive(Debug)]\n\
             pub(crate) struct {name}{generics} {{\n    \
                 /// The object, live while the owner is.\n    \
                 object: {pointer},"
        ));
        if let Some((parent_name, counted)) = &parent {
            self.push(&format!(
                "    /// The parent it is released through.\n    \
                     parent: {}{parent_name},",
                if *counted { "" } else { "&'p " }
            ));
        }
        self.push(&format!("}}\n\nimpl{generics} {name}{generics} {{"));
        self.constructor(line, parent.as_ref(), &pointer);
        self.push(&format!(
            "\n    \
                 /// The object's pointer, still the owner's.\n    \
                 pub(in crate::raw) fn as_ptr(&self) -> *mut super::ffi::{c} {{\n        \
                     self.object.as_ptr()\n    \
                 }}\n\
             \n    \
                 /// The object, lent for as long as the owner lives.\n    \
                 pub(crate) fn borrowed(&self) -> {name}Ref<'_> {{\n        \
                     {name}Ref {{\n            \
                         object: self.object,\n            \
                         lent: ::core::marker::PhantomData,\n        \
                     }}\n    \
                 }}\n\
             }}\n\
             \n\
             impl Drop for {name}{lifetime} {{\n    \
                 fn drop(&mut self) {{"
        ));
        self.release(line);
        self.push("    }\n}");
        if let Some(reference) = &line.reference {
            self.clone_through(&name, c, reference);
        }
        self.borrowed(&name, c);
        self.verdicts(line, &name, lifetime, parent.as_ref());
    }

    /// The body of the owner's `drop`: `line`'s object released once, by
    /// its release function -- through its parent for a child --, and a
    /// value's storage taken back after.
    fn release(&mut self, line: &Line<'_>) {
        let (id, c, release) = (self.binding.precondition, line.c_type, line.release);
        match line.kind {
            Kind::Object => {
                let taking = Taking::of(self.firsts.get(release).map(String::as_str), c);
                match taking {
                    Taking::Pointer => {}
                    Taking::Address => self.push("        let mut object = self.object.as_ptr();"),
                    Taking::Untyped => self.push(
                        "        let object = self.object.as_ptr().cast::<::core::ffi::c_void>();",
                    ),
                }
                self.safety(
                    "        ",
                    &format!(
                        "{id}: the owner holds the object's one reference of its own, handed \
                         over to it, and is dropped once: the object is released once, by \
                         `{release}`, and never used after{}.",
                        match taking {
                            Taking::Pointer => "",
                            Taking::Address => {
                                "; the pointer whose address it is handed is the drop's own \
                                 copy, which it clears"
                            }
                            Taking::Untyped => {
                                "; it takes the object as the untyped pointer it allocated it \
                                 as"
                            }
                        }
                    ),
                );
                self.push(&match taking {
                    Taking::Pointer => {
                        format!("        unsafe {{ super::ffi::{release}(self.object.as_ptr()) }};")
                    }
                    Taking::Address => {
                        format!("        unsafe {{ super::ffi::{release}(&raw mut object) }};")
                    }
                    Taking::Untyped => {
                        format!("        unsafe {{ super::ffi::{release}(object) }};")
                    }
                });
            }
            Kind::Child(of) => {
                self.safety(
                    "        ",
                    &format!(
                        "{id}: the owner holds the object, handed over to it, and its parent \
                         `{of}`, alive while the owner is; it is dropped once: the object is \
                         released once, through its parent, by `{release}`, and never used \
                         after."
                    ),
                );
                self.push(&format!(
                    "        unsafe {{ super::ffi::{release}(self.parent.as_ptr(), \
                     self.object.as_ptr()) }};"
                ));
            }
            Kind::Value(init, success) => {
                self.safety(
                    "        ",
                    &format!(
                        "{id}: the value was initialised by `{init}` when the owner was made, \
                         and is cleared once, here, by `{release}`."
                    ),
                );
                self.push(&format!(
                    "        unsafe {{ super::ffi::{release}(self.object.as_ptr()) }};"
                ));
                if success.is_some() {
                    self.safety(
                        "        ",
                        &format!(
                            "{id}: the storage is the box `new` let go of, holding a `{c}` at \
                             this address, taken back once, here, after the library cleared \
                             the value: nothing reads it after."
                        ),
                    );
                    self.push(
                        "        let storage = unsafe { ::std::boxed::Box::from_raw(self.object.as_ptr()) };\n        \
                         drop(storage);",
                    );
                    return;
                }
                self.safety(
                    "        ",
                    &format!(
                        "{id}: the storage is the box `new` let go of, holding a \
                         `MaybeUninit<{c}>` at this address, taken back once, here, after the \
                         library cleared the value: nothing reads it after."
                    ),
                );
                self.push(&format!(
                    "        let storage = unsafe {{\n            \
                         ::std::boxed::Box::from_raw(\n                \
                             self.object\n                    \
                                 .cast::<::core::mem::MaybeUninit<super::ffi::{c}>>()\n                    \
                                 .as_ptr(),\n            \
                         )\n        \
                     }};\n        \
                     drop(storage);"
                ));
            }
        }
    }

    /// The owner's constructor: `from_owned` for an object or a child,
    /// `new` for a value.
    fn constructor(&mut self, line: &Line<'_>, parent: Option<&(String, bool)>, pointer: &str) {
        let id = self.binding.precondition;
        let c = line.c_type;
        if let Kind::Value(init, Some(success)) = line.kind {
            self.fallible(c, init, success);
            return;
        }
        if let Kind::Value(init, None) = line.kind {
            self.push(&format!(
                "    /// A `{c}` initialised in place by `{init}`, in storage of the owner's\n    \
                     /// own.\n    \
                     pub(in crate::raw) fn new() -> Self {{\n        \
                         let storage = ::std::boxed::Box::<super::ffi::{c}>::new_uninit();\n        \
                         let object =\n            \
                             ::core::ptr::NonNull::from(::std::boxed::Box::leak(storage)).cast::<super::ffi::{c}>();"
            ));
            self.safety(
                "        ",
                &format!(
                    "{id}: `object` is storage of the owner's own, allocated and aligned for a \
                     `{c}`, which stays at its address until the owner is dropped; `{init}` \
                     initialises the value there."
                ),
            );
            self.push(&format!(
                "        unsafe {{ super::ffi::{init}(object.as_ptr()) }};\n        \
                         Self {{ object }}\n    \
                     }}"
            ));
            return;
        }
        let (parameter, field, said) = match parent {
            Some((parent_name, true)) => (
                format!("parent: &{parent_name}, "),
                "\n            parent: parent.clone(),",
                "its parent's owner, a further reference of which the owner keeps, and ",
            ),
            Some((parent_name, false)) => (
                format!("parent: &'p {parent_name}, "),
                "\n            parent,",
                "its parent's owner, borrowed for as long as the owner lives, and ",
            ),
            None => (String::new(), "", ""),
        };
        let parent_word = if parent.is_some() {
            "Takes over the object at `pointer`, of `parent`."
        } else {
            "Takes over the object at `pointer`."
        };
        self.push(&format!(
            "    /// {parent_word}\n    \
                 ///\n    \
                 /// # Safety\n    \
                 ///\n    \
                 /// `pointer` is a live `{c}`{}, whose one reference the caller hands over:\n    \
                 /// the owner releases it.",
            if parent.is_some() { " of `parent`" } else { "" }
        ));
        self.safety(
            "    ",
            &format!(
                "{id}: the caller hands over a live object's one reference; the owner holds \
                 {said}the pointer, and nothing else."
            ),
        );
        self.push(&format!(
            "    pub(in crate::raw) unsafe fn from_owned({parameter}pointer: {pointer}) -> Self {{\n        \
                 Self {{\n            \
                     object: pointer,{field}\n        \
                 }}\n    \
             }}"
        ));
    }

    /// The constructor `new` of a value of `c` that `init` initialises in
    /// place and answers `success` on success: the caller's value is
    /// boxed, at one address from here on, and the init is handed it and
    /// the init's further arguments, the constructor's; on any other answer
    /// the box goes uncleared and the answer is the caller's.
    fn fallible(&mut self, c: &str, init: &str, success: i64) {
        let id = self.binding.precondition;
        let further: Vec<(String, String)> =
            self.parameters
                .get(init)
                .map_or_else(Vec::new, |parameters| {
                    parameters
                        .iter()
                        .skip(1)
                        .map(|(name, kind)| (snake(name), kind.clone()))
                        .collect()
                });
        let answer = self.flags.get(init).cloned().unwrap_or_default();
        let parameters = further
            .iter()
            .map(|(name, kind)| format!(",\n        {name}: {kind}"))
            .collect::<Vec<_>>()
            .concat();
        let arguments = further
            .iter()
            .map(|(name, _)| format!(", {name}"))
            .collect::<Vec<_>>()
            .concat();
        self.push(&format!(
            "    /// A `{c}` holding `value`, initialised in place by `{init}` with the\n    \
                 /// arguments after it, in storage of the owner's own.\n    \
                 ///\n    \
                 /// # Errors\n    \
                 ///\n    \
                 /// What `{init}` answers where it answers other than `{success}`: the\n    \
                 /// storage goes uncleared, the library having made nothing in it to clear.\n    \
                 ///\n    \
                 /// # Safety\n    \
                 ///\n    \
                 /// `value` and the arguments are as `{init}` asks of them, and what their\n    \
                 /// pointers reach lives for as long as the owner does."
        ));
        self.safety(
            "    ",
            &format!(
                "{id}: the caller vouches for `value` and the arguments; the owner holds the \
                 storage, initialised, and nothing else."
            ),
        );
        self.push(&format!(
            "    pub(in crate::raw) unsafe fn new(\n        \
                     value: super::ffi::{c}{parameters},\n    \
                 ) -> ::core::result::Result<Self, {answer}> {{\n        \
                     let object = ::core::ptr::NonNull::from(::std::boxed::Box::leak(\n            \
                         ::std::boxed::Box::new(value),\n        \
                     ));"
        ));
        self.safety(
            "        ",
            &format!(
                "{id}: `object` is storage of the owner's own holding `value`, which stays at \
                 its address until the owner is dropped; `{init}` initialises the value there \
                 with the arguments the caller vouches for."
            ),
        );
        self.push(&format!(
            "        let answer = unsafe {{ super::ffi::{init}(object.as_ptr(){arguments}) }};\n        \
                     if answer == {success} {{\n            \
                         return Ok(Self {{ object }});\n        \
                     }}"
        ));
        self.safety(
            "        ",
            &format!(
                "{id}: the box leaked above, taken back once, here: `{init}` answered a \
                 failure, and the library made nothing in it to clear."
            ),
        );
        self.push(&format!(
            "        drop(unsafe {{ ::std::boxed::Box::<super::ffi::{c}>::from_raw(object.as_ptr()) }});\n        \
                     Err(answer)\n    \
                 }}"
        ));
    }

    /// `Clone` for the owner `name` of `c`, through `reference`.
    fn clone_through(&mut self, name: &str, c: &str, reference: &Reference<'_>) {
        let id = self.binding.precondition;
        let function = reference.function;
        self.push(&format!(
            "\nimpl Clone for {name} {{\n    \
                 /// A further reference of the object, taken by `{function}`.\n    \
                 ///\n    \
                 /// # Panics\n    \
                 ///\n    \
                 /// Where `{function}` refuses it: a `Clone` cannot answer an error.\n    \
                 fn clone(&self) -> Self {{"
        ));
        self.safety(
            "        ",
            &format!(
                "{id}: `self` holds its object alive for the call, and `{function}` takes a \
                 further reference of the library's count, the new owner's own."
            ),
        );
        let answered = match reference.success {
            Some(value) => format!(
                "        let answer = unsafe {{ super::ffi::{function}(self.object.as_ptr()) }};\n        \
                 assert_eq!(answer, {value}, \"`{function}` refused a further reference of a `{c}`\");"
            ),
            None => format!(
                "        let answer = unsafe {{ super::ffi::{function}(self.object.as_ptr()) }};\n        \
                 assert_eq!(\n            \
                     answer,\n            \
                     self.object.as_ptr(),\n            \
                     \"`{function}` answered another object than the `{c}` it was given\"\n        \
                 );"
            ),
        };
        let answered = if reference.success.is_none() && !self.answers_pointer(function) {
            format!("        unsafe {{ super::ffi::{function}(self.object.as_ptr()) }};")
        } else {
            answered
        };
        self.push(&answered);
        self.push("        Self {\n            object: self.object,\n        }\n    }\n}");
    }

    /// Whether `function` answers a pointer, as the declarations say.
    fn answers_pointer(&self, function: &str) -> bool {
        self.answers.get(function) == Some(&true)
    }
}

/// The borrowed form, the thread verdicts and the module's test are the
/// writer's too.
impl Writer<'_> {
    /// The borrowed form `<name>Ref` of `c`.
    fn borrowed(&mut self, name: &str, c: &str) {
        self.push(&format!(
            "\n\
             /// A `{c}` lent by its owner, for no longer than the owner lives.\n\
             #[derive(Debug, Clone, Copy)]\n\
             pub(crate) struct {name}Ref<'a> {{\n    \
                 /// The object, live while the borrow is.\n    \
                 object: ::core::ptr::NonNull<super::ffi::{c}>,\n    \
                 /// The borrow of the owner.\n    \
                 lent: ::core::marker::PhantomData<&'a ()>,\n\
             }}\n\
             \n\
             impl {name}Ref<'_> {{\n    \
                 /// The object's pointer, live for the borrow.\n    \
                 pub(in crate::raw) fn as_ptr(self) -> *mut super::ffi::{c} {{\n        \
                     self.object.as_ptr()\n    \
                 }}\n\
             }}"
        ));
    }

    /// The `Send` and `Sync` of the owner `name` and its borrowed form,
    /// as `line` says.
    fn verdicts(
        &mut self,
        line: &Line<'_>,
        name: &str,
        lifetime: &str,
        parent: Option<&(String, bool)>,
    ) {
        let (Some(id), library, c) = (line.precondition, self.binding.library, line.c_type) else {
            return;
        };
        let carried = match parent {
            Some((parent_name, true)) => {
                format!(
                    " The parent's owner it holds, a `{parent_name}`, goes with it, and is `Send` too."
                )
            }
            Some((parent_name, false)) => {
                format!(
                    " The borrow of its parent, a `{parent_name}`, goes with it, and the parent is `Sync`."
                )
            }
            None => String::new(),
        };
        self.lines.push(String::new());
        self.safety(
            "",
            &format!(
                "{id}: {library} lets a `{c}` be used on another thread than the one that \
                 made it, as the line of handles.list cites; the owner holds nothing else bound \
                 to a thread.{carried}"
            ),
        );
        self.lines
            .push(format!("unsafe impl Send for {name}{lifetime} {{}}"));
        if line.threads != Threads::SendSync {
            return;
        }
        let counted = if line.reference.is_some() {
            ", its references counted atomically"
        } else {
            ""
        };
        self.lines.push(String::new());
        self.safety(
            "",
            &format!(
                "{id}: {library} lets a `{c}` be used on several threads at once{counted}, as \
                 the line of handles.list cites."
            ),
        );
        self.lines
            .push(format!("unsafe impl Sync for {name}{lifetime} {{}}"));
        for verdict in ["Send", "Sync"] {
            self.lines.push(String::new());
            self.safety(
                "",
                &format!(
                    "{id}: a borrowed form is a shared reference to the object, which goes to \
                     and is used on other threads as the owner is `Sync`."
                ),
            );
            self.lines
                .push(format!("unsafe impl {verdict} for {name}Ref<'_> {{}}"));
        }
    }

    /// The module's test: each verdict of `lines`, held at compile time.
    fn test(&mut self, lines: &[Line<'_>]) {
        let mut ids: Vec<&str> = Vec::new();
        let mut calls = Vec::new();
        for line in lines {
            let Some(id) = line.precondition else {
                continue;
            };
            if !ids.contains(&id) {
                ids.push(id);
            }
            let name = owner_name(line.named);
            let lifetime = match line.kind {
                Kind::Child(parent)
                    if lines
                        .iter()
                        .any(|other| other.named == parent && other.reference.is_none()) =>
                {
                    "<'static>"
                }
                _ => "",
            };
            calls.push(format!("        send::<super::{name}{lifetime}>();"));
            if line.threads == Threads::SendSync {
                calls.push(format!("        sync::<super::{name}{lifetime}>();"));
                calls.push(format!("        send::<super::{name}Ref<'static>>();"));
                calls.push(format!("        sync::<super::{name}Ref<'static>>();"));
            }
        }
        if ids.is_empty() {
            return;
        }
        self.push(&format!(
            "\n\
             #[cfg(test)]\n\
             mod tests {{\n    \
                 /// Verifies: {}. Technique: decision-table. Oracle: specification -- each\n    \
                 /// owner and borrowed form is `Send` and `Sync` as its line of handles.list\n    \
                 /// says, which the compiler holds: a call below does not compile where a\n    \
                 /// type lacks its verdict; a type the list gives none is neither, by the\n    \
                 /// pointer it holds.\n    \
                 #[test]\n    \
                 fn each_handle_carries_the_thread_verdict_its_line_cites() {{\n        \
                     fn send<T: Send>() {{}}",
            ids.join(", ")
        ));
        // `sync` is written only where a line calls it: a helper no call
        // reaches would be a line of the binding no test runs.
        if lines.iter().any(|line| line.threads == Threads::SendSync) {
            self.push("        fn sync<T: Sync>() {}");
        }
        self.lines.extend(calls);
        self.push("    }\n}");
    }
}

/// `binding`'s `src/raw/handles.rs`, written from its `list`, over
/// `declarations`, the text of its generated `src/raw/ffi.rs`, its header
/// saying `licence`, the crate's ([`super::generator::offered`]).
///
/// # Errors
///
/// [`Error`], naming the first line that breaks a rule of the list and
/// which.
pub fn written(
    binding: &Binding,
    list: &str,
    declarations: &str,
    licence: &str,
) -> Result<String, Error> {
    let declarations = Declarations::of(declarations);
    let lines = lines(list, &declarations)?;
    let answers = declarations
        .functions
        .iter()
        .map(|(name, (_, answer))| (name.clone(), matches!(answer, Answer::Pointer(_))))
        .collect();
    let flags = declarations
        .functions
        .iter()
        .filter_map(|(name, (_, answer))| match answer {
            Answer::Other(flag) => Some((name.clone(), flag.clone())),
            Answer::Nothing | Answer::Pointer(_) => None,
        })
        .collect();
    let mut writer = Writer {
        binding,
        licence,
        lines: Vec::new(),
        answers,
        firsts: declarations.firsts.clone(),
        parameters: declarations.parameters,
        flags,
    };
    writer.header();
    for line in &lines {
        writer.lines.push(String::new());
        writer.handle(line, &lines);
    }
    writer.test(&lines);
    let mut text = writer.lines.join("\n");
    text.push('\n');
    Ok(text)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{
        Answer, Declarations, Error, HANDLES, LIST, Refusal, Taking, first_parameter, owner_name,
        parameters, rust_name, signed, snake, written,
    };
    use crate::binding::{Binding, Enumerators, Macros, Source};

    /// The licence the fixture's crate is offered under, the workspace's.
    const APACHE: &str = "Apache-2.0";

    /// The fixture library's binding.
    const FIXTURE: Binding = Binding {
        path: "crates/atomos-fixture",
        library: "Fixture",
        licence: "under the Apache License 2.0",
        source: Source::Package {
            package: "libfixture-dev",
            release: "Fixture 1",
            headers: "/usr/include/fixture",
        },
        defines: &[],
        opaque: &[],
        renamed: &[],
        enumerators: Enumerators::Prefixed,
        macros: Macros::Signed,
        precondition: "FX-1",
    };

    /// The fixtures' directory.
    fn fixtures() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/binding/handles")
    }

    /// The fixture `name`, read.
    fn fixture(name: &str) -> String {
        std::fs::read_to_string(fixtures().join(name)).expect("the fixture")
    }

    /// The fixture library's handles, written.
    fn fixture_handles() -> String {
        written(&FIXTURE, &fixture(LIST), &fixture("ffi.txt"), APACHE).expect("written")
    }

    /// Verifies: REQ-CI-640. Technique: partition, a handle of each kind,
    /// each answer of a reference function and none, each thread verdict.
    /// Oracle: the approved golden -- the owner and borrowed form of every
    /// line, as decision 0422 section 4 shapes them.
    #[test]
    fn the_fixture_library_s_handles_are_written_as_approved() {
        assert_eq!(HANDLES, "src/raw/handles.rs");
        atomos_testkit::golden::held(fixtures().join("handles.golden"), fixture_handles());
    }

    /// Verifies: REQ-CI-640. Technique: scenario. Oracle: the pinned
    /// compiler and Clippy -- the fixture library's handles, beside its
    /// declarations, in a crate shaped as a binding crate is (its `raw`
    /// module the one that lifts `unsafe_code`), compile with their test
    /// under the workspace's pedantic level and decision 0422 section 9's
    /// lints at the levels the workspace sets them (`unnecessary_safety_comment`
    /// not among them: it refuses the `SAFETY:` comment C-UNSAFE-1 asks above
    /// a block of foreign declarations), every warning an error; `dead_code` alone is allowed, since
    /// no safe layer of the fixture's uses the handles.
    #[test]
    fn the_written_handles_compile_under_the_binding_lints() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        std::fs::create_dir(root.join("raw")).expect("made");
        std::fs::write(root.join("raw/ffi.rs"), fixture("ffi.txt")).expect("written");
        std::fs::write(root.join("raw/handles.rs"), fixture_handles()).expect("written");
        std::fs::write(
            root.join("lib.rs"),
            "//! The fixture library's binding, shaped as a binding crate is.\n\
             #![deny(unsafe_code)]\n\
             mod raw {\n\
             \x20   //! The fixture's foreign calls.\n\
             \x20   #![expect(\n\
             \x20       clippy::allow_attributes_without_reason,\n\
             \x20       reason = \"the one lift of a binding crate, as section 3 words it\"\n\
             \x20   )]\n\
             \x20   #![allow(unsafe_code)] // The fixture's foreign calls.\n\
             \x20   #[expect(\n\
             \x20       non_camel_case_types,\n\
             \x20       unreachable_pub,\n\
             \x20       reason = \"bindgen keeps the header's names\"\n\
             \x20   )]\n\
             \x20   mod ffi;\n\
             \x20   pub(crate) mod handles;\n\
             }\n",
        )
        .expect("written");
        let lints = [
            "-Dwarnings",
            "-Dmissing_docs",
            "-Dmissing_debug_implementations",
            "-Dunreachable_pub",
            "-Dunsafe_op_in_unsafe_fn",
            "-Dimproper_ctypes",
            "-Dimproper_ctypes_definitions",
            "-Dclippy::pedantic",
            "-Dclippy::allow_attributes",
            "-Dclippy::allow_attributes_without_reason",
            "-Dclippy::partial_pub_fields",
            "-Dclippy::undocumented_unsafe_blocks",
            "-Dclippy::multiple_unsafe_ops_per_block",
            "-Dclippy::missing_safety_doc",
            "-Dclippy::macro_metavars_in_unsafe",
            "-Dclippy::borrow_as_ptr",
            "-Dclippy::ptr_as_ptr",
            "-Dclippy::ptr_cast_constness",
            "-Dclippy::ref_as_ptr",
            "-Dclippy::as_ptr_cast_mut",
            "-Dclippy::cast_ptr_alignment",
            "-Adead_code",
        ];
        let said = atomos_testkit::run::Run::new("clippy-driver")
            .args([
                "--edition",
                "2024",
                "--test",
                "--emit",
                "metadata",
                "--crate-name",
            ])
            .args(["fixture", "-o"])
            .args([root.join("fixture.rmeta")])
            .args(lints)
            .args([root.join("lib.rs")])
            .current_dir(root)
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("clippy-driver ran");
        assert!(
            said.status.success(),
            "the written handles do not compile cleanly: {}",
            String::from_utf8_lossy(&said.stderr)
        );
    }

    /// Verifies: REQ-CI-640. Technique: partition. Oracle: decision 0422's
    /// names -- a C type's parts each capitalised, a closing `t` dropped.
    #[test]
    fn a_c_type_is_named_in_rust_s_form() {
        for (c, rust) in [
            ("EVP_MD_CTX", "EvpMdCtx"),
            ("mpz_t", "Mpz"),
            ("libinput", "Libinput"),
            ("__mpz_struct", "MpzStruct"),
            ("t", "T"),
            ("gbm_bo", "GbmBo"),
        ] {
            assert_eq!(rust_name(c), rust, "{c}");
        }
    }

    /// Verifies: REQ-CI-640. Technique: syntax, a first parameter of each
    /// form and none. Oracle: Rust's function syntax as bindgen and rustfmt
    /// write it, and decision 0422 section 4.1 -- an object freed by its
    /// pointer, by the address of a pointer the release clears (`T **`), or
    /// by the library's untyped free (`void *`).
    #[test]
    fn a_release_function_takes_its_object_as_its_first_parameter_says() {
        for (signature, first) in [
            ("pub fn f(a: *mut x);", Some("*mut x")),
            ("pub fn f(a: *mut *mut x, b: u8);", Some("*mut *mut x")),
            (
                "pub fn f( a : *mut   ::core::ffi::c_void );",
                Some("*mut ::core::ffi::c_void"),
            ),
            (
                "pub fn f(h: Option<unsafe extern \"C\" fn(x: i32, y: i32) -> i32>, b: u8);",
                Some("Option<unsafe extern \"C\" fn(x: i32, y: i32) -> i32>"),
            ),
            ("pub fn f();", None),
            ("pub fn f(a: u8", None),
        ] {
            assert_eq!(first_parameter(signature).as_deref(), first, "{signature}");
        }
        assert_eq!(Taking::of(Some("*mut x"), "x"), Taking::Pointer);
        assert_eq!(Taking::of(Some("*mut x_t"), "x"), Taking::Pointer);
        assert_eq!(Taking::of(None, "x"), Taking::Pointer);
        assert_eq!(Taking::of(Some("*mut *mut x"), "x"), Taking::Address);
        assert_eq!(Taking::of(Some("*mut *mut y"), "x"), Taking::Pointer);
        assert_eq!(
            Taking::of(Some("*mut ::core::ffi::c_void"), "x"),
            Taking::Untyped
        );
        let declared = Declarations::of(
            "pub fn close(a: *mut *mut t);
pub fn free(p: *mut ::core::ffi::c_void);
",
        );
        assert_eq!(
            declared.firsts.get("close").map(String::as_str),
            Some("*mut *mut t")
        );
        assert_eq!(
            declared.firsts.get("free").map(String::as_str),
            Some("*mut ::core::ffi::c_void")
        );
    }

    /// Verifies: REQ-CI-640. Technique: syntax, each form a declaration
    /// takes, and an opaque structure under no, one and two aliases and
    /// aliases that name each other. Oracle: Rust's function syntax as
    /// bindgen and rustfmt write it, a `safe fn` a function; bindgen's
    /// opaque structure, its `_unused: [u8; 0]` alone.
    #[test]
    fn a_declaration_s_parameters_and_answer_are_read() {
        let pointer = |name: &str| Answer::Pointer(name.to_owned());
        for (signature, read) in [
            ("pub fn f();", Some((0, Answer::Nothing))),
            ("pub fn f(a: *mut x) -> *mut x;", Some((1, pointer("x")))),
            (
                "pub fn f( a: *mut x, b: *mut y, ) -> ::core::ffi::c_int;",
                Some((2, Answer::Other("::core::ffi::c_int".to_owned()))),
            ),
            (
                "pub fn f(a: [u8; 4], h: Option<unsafe extern \"C\" fn(x: i32, y: i32) -> i32>);",
                Some((2, Answer::Nothing)),
            ),
            ("pub fn f(a: u8", None),
            ("pub const X: u8 = 0;", None),
        ] {
            assert_eq!(signed(signature), read, "{signature}");
        }
        let declared = Declarations::of(
            "pub type t = u8;\npub fn whole(a: *mut t) -> *mut t;\n\
             pub safe fn size(a: i32) -> i32;\npub fn cut(a: *mut t,\n",
        );
        assert_eq!(
            declared.functions.keys().collect::<Vec<_>>(),
            ["size", "whole"],
            "a function declared safe is a function; a declaration the text ends inside of \
             declares nothing"
        );
        assert!(declared.types.contains("t"));
        let declared = Declarations::of(
            "pub struct o {\n    _unused: [u8; 0],\n}\npub type o_t = o;\npub type p_t = o_t;\n\
             pub struct f {\n    pub size: i32,\n}\npub type f_t = f;\n\
             pub type a = b;\npub type b = a;\n",
        );
        for (c_type, opaque) in [
            ("o", true),
            ("o_t", true),
            ("p_t", true),
            ("f", false),
            ("f_t", false),
            ("a", false),
            ("unknown", false),
        ] {
            assert_eq!(declared.is_opaque(c_type), opaque, "{c_type}");
        }
    }

    /// Verifies: REQ-CI-640. Technique: syntax, a parameter list of none,
    /// of one, of a callback's and of bracketed types, and the names of a
    /// role and of a C parameter in each case they take. Oracle: Rust's
    /// function syntax as bindgen and rustfmt write it; decision 0422's
    /// names -- the role's in Rust's form after the type's, and a C
    /// parameter in Rust's form for a variable.
    #[test]
    fn a_fallible_init_s_parameters_and_a_role_s_owner_are_named() {
        let owned = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(name, kind)| ((*name).to_owned(), (*kind).to_owned()))
                .collect()
        };
        for (signature, read) in [
            ("pub fn f();", owned(&[])),
            ("pub fn f(a: *mut x) -> i32;", owned(&[("a", "*mut x")])),
            (
                "pub fn f( strm: z_streamp, windowBits: ::core::ffi::c_int, ) -> i32;",
                owned(&[("strm", "z_streamp"), ("windowBits", "::core::ffi::c_int")]),
            ),
            (
                "pub fn f(a: [u8; 4], h: Option<unsafe extern \"C\" fn(x: i32, y: i32) -> i32>);",
                owned(&[
                    ("a", "[u8; 4]"),
                    ("h", "Option<unsafe extern \"C\" fn(x: i32, y: i32) -> i32>"),
                ]),
            ),
        ] {
            assert_eq!(parameters(signature), read, "{signature}");
        }
        for (c, rust) in [
            ("windowBits", "window_bits"),
            ("blockSize100k", "block_size100k"),
            ("stream_size", "stream_size"),
            ("Level", "level"),
            ("a_B", "a_b"),
        ] {
            assert_eq!(snake(c), rust, "{c}");
        }
        for (named, owner) in [
            ("z_stream/inflate", "ZStreamInflate"),
            ("bz_stream/decompress", "BzStreamDecompress"),
            ("mpz_t", "Mpz"),
        ] {
            assert_eq!(owner_name(named), owner, "{named}");
        }
    }

    /// The refusal `list` meets over the fixture's declarations.
    fn refusal(list: &str) -> Error {
        written(&FIXTURE, list, &fixture("ffi.txt"), APACHE).expect_err("refused")
    }

    /// Each case of `cases`, a list, the line it is refused at and why,
    /// refused as it says.
    fn refused_as(cases: Vec<(String, usize, Refusal)>) {
        for (list, line, expected) in cases {
            assert_eq!(
                refusal(&list),
                Error {
                    line,
                    refusal: expected
                },
                "{list}"
            );
        }
    }

    /// Verifies: REQ-CI-640. Technique: syntax, error guessing, a breaker of
    /// each rule of a line's columns and of the lines' order. Oracle: the
    /// list's specification (the module's documentation, decision 0422
    /// section 4) -- each refused, naming the line and the rule it breaks.
    #[test]
    fn a_line_that_breaks_a_rule_of_its_columns_is_refused_naming_it() {
        let bus = "fx_bus object fx_bus_unref atomic:fx_bus_ref Send+Sync FX-2\n";
        let cursor = "fx_cursor object fx_cursor_free - - -\n";
        let owned = str::to_owned;
        refused_as(vec![
            (
                owned("fx_cursor object fx_cursor_free -\n"),
                1,
                Refusal::Columns { found: 4 },
            ),
            (
                owned("fx_cursor thing fx_cursor_free - - -\n"),
                1,
                Refusal::Kind {
                    kind: owned("thing"),
                },
            ),
            (
                owned("fx_cursor child: fx_cursor_free - - -\n"),
                1,
                Refusal::Kind {
                    kind: owned("child:"),
                },
            ),
            (
                owned("fx_cursor object fx_cursor_free - Sync FX-2\n"),
                1,
                Refusal::Threads {
                    threads: owned("Sync"),
                },
            ),
            (
                owned("fx_cursor object fx_cursor_free - Send -\n"),
                1,
                Refusal::Uncited { threads: "Send" },
            ),
            (
                owned("fx_bus object fx_bus_unref atomic:fx_bus_ref Send+Sync -\n"),
                1,
                Refusal::Uncited {
                    threads: "Send+Sync",
                },
            ),
            (
                owned("fx_cursor object fx_cursor_free - - FX-2\n"),
                1,
                Refusal::Cited {
                    precondition: owned("FX-2"),
                },
            ),
            (
                owned("fx_cursor object fx_cursor_free - Send fx-2\n"),
                1,
                Refusal::Unnamed {
                    precondition: owned("fx-2"),
                },
            ),
            (
                owned("fx_key object fx_key_free atomic:fx_key_up_ref=one Send+Sync FX-3\n"),
                1,
                Refusal::Flag {
                    function: owned("fx_key_up_ref"),
                    value: owned("one"),
                },
            ),
            (
                format!("{cursor}{bus}"),
                2,
                Refusal::Unsorted {
                    c_type: owned("fx_bus"),
                },
            ),
            (
                format!("{cursor}{cursor}"),
                2,
                Refusal::Unsorted {
                    c_type: owned("fx_cursor"),
                },
            ),
        ]);
        assert_eq!(
            refusal("fx_cursor object\n").to_string(),
            "handles.list, line 1: it has 2 columns, where a handle's line has six: <C type> \
             <kind> <release fn> <reference> <threads> <precondition>"
        );
    }

    /// Verifies: REQ-CI-640. Technique: error guessing, a breaker of each rule
    /// that holds a line to the declarations and of its reference function.
    /// Oracle: the list's specification (the module's documentation,
    /// decision 0422 section 4) -- each refused, naming the line and the rule.
    #[test]
    fn a_line_its_declarations_do_not_bear_is_refused_naming_it() {
        let owned = str::to_owned;
        refused_as(vec![
            (
                owned("fx_mouse object fx_cursor_free - - -\n"),
                1,
                Refusal::Undeclared {
                    what: "type",
                    name: owned("fx_mouse"),
                },
            ),
            (
                owned("fx_cursor object fx_cursor_close - - -\n"),
                1,
                Refusal::Undeclared {
                    what: "function",
                    name: owned("fx_cursor_close"),
                },
            ),
            (
                owned("fx_number_t value:fx_number_make fx_number_clear - - -\n"),
                1,
                Refusal::Undeclared {
                    what: "function",
                    name: owned("fx_number_make"),
                },
            ),
            (
                owned("fx_cursor object fx_window_destroy - - -\n"),
                1,
                Refusal::Arity {
                    function: owned("fx_window_destroy"),
                    takes: 2,
                    role: "release",
                    kind: "object",
                    wants: 1,
                },
            ),
            (
                owned("fx_number_t value:fx_surface_destroy fx_number_clear - - -\n"),
                1,
                Refusal::Arity {
                    function: owned("fx_surface_destroy"),
                    takes: 2,
                    role: "init",
                    kind: "value",
                    wants: 1,
                },
            ),
            (
                owned("fx_bus object fx_bus_unref fx_surface_destroy - -\n"),
                1,
                Refusal::Arity {
                    function: owned("fx_surface_destroy"),
                    takes: 2,
                    role: "reference",
                    kind: "object",
                    wants: 1,
                },
            ),
        ]);
    }

    /// Verifies: REQ-CI-640. Technique: error guessing, a `Send` line with a
    /// reference function of each count, and a `Send` child cloning such a
    /// parent. Oracle: decision 0422 section 4.3 -- a clone sent away while
    /// its owner stays is one object on two threads, which `Send` alone does
    /// not allow: each refused at the `Send` line, naming its function.
    #[test]
    fn a_send_handle_with_a_reference_function_is_refused() {
        let owned = str::to_owned;
        refused_as(vec![
            (
                owned("fx_list object fx_list_free fx_list_hold Send FX-4\n"),
                1,
                Refusal::Cloned {
                    function: owned("fx_list_hold"),
                },
            ),
            (
                owned("fx_key object fx_key_free atomic:fx_key_up_ref=1 Send FX-3\n"),
                1,
                Refusal::Cloned {
                    function: owned("fx_key_up_ref"),
                },
            ),
            (
                owned(
                    "fx_bus object fx_bus_unref atomic:fx_bus_ref Send FX-2\n\
                     fx_surface child:fx_bus fx_surface_destroy - Send FX-6\n",
                ),
                1,
                Refusal::Cloned {
                    function: owned("fx_bus_ref"),
                },
            ),
        ]);
    }

    /// Verifies: REQ-CI-640. Technique: error guessing, a breaker of each rule
    /// of a role: a role that is no C identifier, two lines of one role, and
    /// a child of a type its roles own. Oracle: the list's specification (the
    /// module's documentation, decision 0422 section 4) -- each refused,
    /// naming the line and the rule.
    #[test]
    fn a_role_its_line_does_not_bear_is_refused_naming_it() {
        let owned = str::to_owned;
        let reading = "fx_stream/reading value:fx_stream_read_open=0 fx_stream_read_close - - -\n";
        let writing = "fx_stream/writing value:fx_stream_open=0 fx_stream_close - - -\n";
        let role = |role: &str| Refusal::Role {
            role: role.to_owned(),
        };
        refused_as(vec![
            (
                owned("fx_stream/ value:fx_stream_open=0 fx_stream_close - - -\n"),
                1,
                role(""),
            ),
            (
                owned("fx_stream/a/b value:fx_stream_open=0 fx_stream_close - - -\n"),
                1,
                role("a/b"),
            ),
            (
                owned("fx_stream/2x value:fx_stream_open=0 fx_stream_close - - -\n"),
                1,
                role("2x"),
            ),
            (
                format!("{reading}{reading}"),
                2,
                Refusal::Unsorted {
                    c_type: owned("fx_stream/reading"),
                },
            ),
            (
                format!("{writing}{reading}"),
                2,
                Refusal::Unsorted {
                    c_type: owned("fx_stream/reading"),
                },
            ),
            (
                format!("{reading}fx_window child:fx_stream fx_window_destroy - - -\n"),
                2,
                Refusal::Parent {
                    parent: owned("fx_stream"),
                    why: "no line of the list names",
                },
            ),
        ]);
    }

    /// Verifies: REQ-CI-640. Technique: error guessing, a breaker of each rule
    /// of an init: one named nowhere or of no success value that is a number,
    /// one that answers a flag the line names no success value of, one that
    /// answers nothing or a pointer, and one that takes no storage. Oracle:
    /// the list's specification (the module's documentation, decision 0422
    /// section 4) -- each refused, naming the line and the rule.
    #[test]
    fn an_init_its_line_does_not_bear_is_refused_naming_it() {
        let owned = str::to_owned;
        refused_as(vec![
            (
                owned("fx_stream/reading value:=0 fx_stream_read_close - - -\n"),
                1,
                Refusal::Kind {
                    kind: owned("value:=0"),
                },
            ),
            (
                owned(
                    "fx_stream/reading value:fx_stream_read_open=ok fx_stream_read_close - - -\n",
                ),
                1,
                Refusal::Flag {
                    function: owned("fx_stream_read_open"),
                    value: owned("ok"),
                },
            ),
            (
                owned("fx_stream/reading value:fx_stream_close fx_stream_read_close - - -\n"),
                1,
                Refusal::Initialised {
                    function: owned("fx_stream_close"),
                    answer: owned("::core::ffi::c_int"),
                },
            ),
            (
                owned("fx_number_t value:fx_number_init=0 fx_number_clear - - -\n"),
                1,
                Refusal::Flagged {
                    function: owned("fx_number_init"),
                    answer: owned("nothing"),
                },
            ),
            (
                owned("fx_number_t value:fx_number_new=0 fx_number_clear - - -\n"),
                1,
                Refusal::Initialised {
                    function: owned("fx_number_new"),
                    answer: owned("*mut fx_number_t"),
                },
            ),
            (
                owned("fx_stream/reading value:fx_stream_shut=0 fx_stream_read_close - - -\n"),
                1,
                Refusal::Undeclared {
                    what: "function",
                    name: owned("fx_stream_shut"),
                },
            ),
            (
                owned("fx_stream/reading value:fx_stream_count=0 fx_stream_read_close - - -\n"),
                1,
                Refusal::Arity {
                    function: owned("fx_stream_count"),
                    takes: 0,
                    role: "init",
                    kind: "value",
                    wants: 1,
                },
            ),
        ]);
    }

    /// Verifies: REQ-CI-640. Technique: error guessing, a breaker of each rule
    /// of a reference function: who may have one, its count, its answer.
    /// Oracle: the list's specification (the module's documentation,
    /// decision 0422 section 4) -- each refused, naming the line and the rule.
    #[test]
    fn a_reference_function_its_line_does_not_bear_is_refused_naming_it() {
        let bus = "fx_bus object fx_bus_unref atomic:fx_bus_ref Send+Sync FX-2\n";
        let owned = str::to_owned;
        refused_as(vec![
            (
                format!("{bus}fx_surface child:fx_bus fx_surface_destroy fx_bus_ref - -\n"),
                2,
                Refusal::Counted {
                    kind: "child",
                    function: owned("fx_bus_ref"),
                },
            ),
            (
                owned("fx_number_t value:fx_number_init fx_number_clear fx_list_hold - -\n"),
                1,
                Refusal::Counted {
                    kind: "value",
                    function: owned("fx_list_hold"),
                },
            ),
            (
                owned("fx_bus object fx_bus_unref fx_bus_ref Send+Sync FX-2\n"),
                1,
                Refusal::Unatomic {
                    threads: "Send+Sync",
                    function: owned("fx_bus_ref"),
                },
            ),
            (
                owned("fx_number_t value:fx_number_set fx_number_clear - - -\n"),
                1,
                Refusal::Initialised {
                    function: owned("fx_number_set"),
                    answer: owned("::core::ffi::c_int"),
                },
            ),
            (
                owned("fx_number_t value:fx_number_new fx_number_clear - - -\n"),
                1,
                Refusal::Initialised {
                    function: owned("fx_number_new"),
                    answer: owned("*mut fx_number_t"),
                },
            ),
            (
                owned("fx_cursor_t value:fx_cursor_free fx_cursor_free - - -\n"),
                1,
                Refusal::Opaque {
                    c_type: owned("fx_cursor_t"),
                },
            ),
            (
                owned("fx_key object fx_key_free fx_key_up_ref - -\n"),
                1,
                Refusal::Unflagged {
                    function: owned("fx_key_up_ref"),
                    answer: owned("::core::ffi::c_int"),
                },
            ),
            (
                owned("fx_bus object fx_bus_unref fx_bus_ref=1 - -\n"),
                1,
                Refusal::Flagged {
                    function: owned("fx_bus_ref"),
                    answer: owned("*mut fx_bus"),
                },
            ),
            (
                owned("fx_list object fx_list_free fx_list_hold=1 - -\n"),
                1,
                Refusal::Flagged {
                    function: owned("fx_list_hold"),
                    answer: owned("nothing"),
                },
            ),
            (
                owned("fx_cursor object fx_cursor_free fx_bus_ref - -\n"),
                1,
                Refusal::Answer {
                    function: owned("fx_bus_ref"),
                    answer: owned("*mut fx_bus"),
                },
            ),
        ]);
    }

    /// Verifies: REQ-CI-640. Technique: error guessing, a breaker of each rule
    /// that holds a child to its parent and of the Rust names. Oracle: the
    /// list's specification (the module's documentation, decision 0422
    /// section 4) -- each refused, naming the line and the rule.
    #[test]
    fn a_child_its_parent_does_not_bear_or_a_name_twice_is_refused() {
        let bus = "fx_bus object fx_bus_unref atomic:fx_bus_ref Send+Sync FX-2\n";
        let cursor = "fx_cursor object fx_cursor_free - - -\n";
        let owned = str::to_owned;
        refused_as(vec![
            (
                owned("fx_surface child:fx_bus fx_surface_destroy - - -\n"),
                1,
                Refusal::Parent {
                    parent: owned("fx_bus"),
                    why: "no line of the list names",
                },
            ),
            (
                owned("fx_surface child:fx_surface fx_surface_destroy - - -\n"),
                1,
                Refusal::Parent {
                    parent: owned("fx_surface"),
                    why: "is itself",
                },
            ),
            (
                format!(
                    "{bus}fx_surface child:fx_bus fx_surface_destroy - - -\n\
                     fx_window child:fx_surface fx_surface_destroy - - -\n"
                ),
                3,
                Refusal::Parent {
                    parent: owned("fx_surface"),
                    why: "is a child itself: a child's parent is an object or a value, which \
                          its release function is handed",
                },
            ),
            (
                format!("{cursor}fx_window child:fx_cursor fx_window_destroy - Send FX-6\n"),
                2,
                Refusal::Wider {
                    threads: "Send",
                    parent: owned("fx_cursor"),
                    theirs: "-",
                },
            ),
            (
                owned(
                    "fx_cursor object fx_cursor_free - Send FX-2\n\
                     fx_window child:fx_cursor fx_window_destroy - Send FX-6\n",
                ),
                2,
                Refusal::Wider {
                    threads: "Send",
                    parent: owned("fx_cursor"),
                    theirs: "Send",
                },
            ),
            (
                owned(
                    "fx_number object fx_list_free - - -\n\
                     fx_number_t value:fx_number_init fx_number_clear - - -\n",
                ),
                2,
                Refusal::Collision {
                    name: owned("FxNumberRef"),
                },
            ),
        ]);
    }

    /// Verifies: REQ-CI-640. Technique: boundary, a list of no handle and
    /// one of no thread verdict. Oracle: specification -- the header, under
    /// the crate's licence (C-LICENCE-2), and no handle, and no test where
    /// there is no verdict to hold.
    #[test]
    fn a_list_of_no_verdict_writes_no_test() {
        let none = written(
            &FIXTURE,
            "# Nothing.\n\n",
            &fixture("ffi.txt"),
            "MIT OR Apache-2.0",
        )
        .expect("written");
        assert!(none.starts_with("// SPDX-License-Identifier: MIT OR Apache-2.0\n"));
        assert!(
            none.contains("`cargo xtask build binding atomos-fixture`"),
            "{none}"
        );
        assert!(!none.contains("struct"), "{none}");
        let unshared = written(
            &FIXTURE,
            "fx_cursor object fx_cursor_free - - -\n",
            &fixture("ffi.txt"),
            APACHE,
        )
        .expect("written");
        assert!(
            unshared.contains("pub(crate) struct FxCursor {"),
            "{unshared}"
        );
        assert!(!unshared.contains("unsafe impl"), "{unshared}");
        assert!(!unshared.contains("#[cfg(test)]"), "{unshared}");
    }

    /// Verifies: REQ-CI-640. Technique: decision-table. Oracle:
    /// specification -- the thread verdicts' test holds the helper for
    /// `Sync` only where a line of the list is `Send+Sync`, so that no line
    /// of a binding's test goes unrun: a list of `Send` lines alone writes
    /// `send` and no `sync`, and a `Send+Sync` line writes both.
    #[test]
    fn the_sync_helper_is_written_only_where_a_line_is_shared() {
        let sent = written(
            &FIXTURE,
            "fx_number_t value:fx_number_init fx_number_clear - Send FX-5\n",
            &fixture("ffi.txt"),
            APACHE,
        )
        .expect("written");
        assert!(sent.contains("        fn send<T: Send>() {}\n"), "{sent}");
        assert!(
            sent.contains("        send::<super::FxNumber>();"),
            "{sent}"
        );
        assert!(!sent.contains("fn sync"), "{sent}");
        let shared = written(
            &FIXTURE,
            "fx_cursor object fx_cursor_free - Send+Sync FX-7\n",
            &fixture("ffi.txt"),
            APACHE,
        )
        .expect("written");
        assert!(
            shared.contains("        fn sync<T: Sync>() {}\n"),
            "{shared}"
        );
        assert!(
            shared.contains("        sync::<super::FxCursor>();"),
            "{shared}"
        );
    }
}
