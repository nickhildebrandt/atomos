// SPDX-License-Identifier: MIT OR Apache-2.0

//! `error!` as a caller's crate meets it: each form of a type it takes,
//! its message, its cause and its conversion.
//!
//! Technique: partition (each shape of a variant and a struct, each mark
//! of a field, each kind of cause). Oracle: specification -- the message
//! the declaration writes, and the chain `said` says whole.

use std::error::Error as _;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use atomos_error::said;

/// The most a name may be long, which a message names from the module.
const LONGEST: usize = 64;

atomos_error::error! {
    /// Every shape of a variant that says its message.
    #[derive(Debug)]
    pub enum Unread {
        /// A unit variant, its message a literal alone.
        #[error("the file is empty")]
        Empty,
        /// A unit variant that names a constant of its module.
        #[error("a name is longer than {LONGEST} bytes")]
        Long,
        /// A unit variant whose literal escapes a brace.
        #[error("a {{ opens no block")]
        Brace,
        /// Named fields, named in the message, their cause beside them.
        #[error("the settings at {path} could not be opened at line {line}")]
        Opened {
            /// Where.
            path: String,
            /// The line.
            line: usize,
            /// Why.
            #[source]
            cause: std::io::Error,
        },
        /// A named field the message leaves out, and arguments after the
        /// literal, expressions of the fields.
        #[error("{read} of {} lines read", lines.len())]
        Short {
            /// How many were read.
            read: usize,
            /// The lines.
            lines: Vec<String>,
            /// Kept for a caller, and said nowhere.
            kept: u8,
        },
        /// A path, displayed as the argument after the literal says.
        #[error("nothing at {path}", path = path.display())]
        Missing {
            /// The path.
            path: PathBuf,
        },
        /// A tuple's fields by their place, the cause last.
        #[error("line {0} holds {1:?}")]
        Line(usize, String, #[source] std::io::Error),
        /// A tuple's field named in an argument, as `thiserror` names it.
        #[error("the {} is not known", .0.to_uppercase())]
        Unknown(String),
        /// A tuple's fields named in a call, a field of their own and a
        /// condition, and a path displayed.
        #[error("{} at {}: {}, beside {}", quoted(&.0), .1.0, if *.2 { "kept" } else { "lost" }, .3.display())]
        Placed(String, (u8, u8), bool, PathBuf),
        /// A tuple variant that hands its one field's message and cause on.
        #[error(transparent)]
        Text(#[from] std::str::Utf8Error),
        /// A named variant that hands its one field's message and cause on.
        #[error(transparent)]
        Number {
            /// The number's refusal.
            #[from]
            refusal: std::num::ParseIntError,
        },
        /// A cause behind a box, of no type known.
        #[error("the reader stopped")]
        Boxed(#[source] Box<dyn std::error::Error + Send + Sync>),
        /// A cause shared, behind an `Arc`, of no type known.
        #[error("the reader stopped for all")]
        Shared(#[source] Arc<dyn std::error::Error + Send + Sync>),
        /// A cause marked as it may be, after its documentation.
        #[error("the store refused")]
        Stored {
            /// Why, documented.
            #[source]
            cause: Inner,
        },
    }
}

atomos_error::error! {
    /// Causes that may not be there, and one of this thread's alone.
    #[derive(Debug)]
    enum Maybe {
        /// A cause behind a box, or none.
        #[error("the archive stopped")]
        Archive(#[source] Option<Box<dyn std::error::Error + Send + Sync>>),
        /// A cause of a type known, or none.
        #[error("the index stopped")]
        Index(#[source] Option<std::io::Error>),
        /// A cause behind a box that stays on its thread.
        #[error("the window stopped")]
        Window(#[source] Box<dyn std::error::Error>),
    }
}

atomos_error::error! {
    /// A cause beneath a cause.
    #[error("the inner store is full")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Inner;
}

atomos_error::error! {
    /// A struct of named fields.
    #[error("the vault {name} does not open")]
    #[derive(Debug)]
    pub struct Locked {
        /// Its name.
        pub name: String,
        /// Why.
        #[source]
        pub cause: Inner,
    }
}

atomos_error::error! {
    /// A tuple struct made from its cause.
    #[error("the key could not be read")]
    #[derive(Debug)]
    pub struct Keyless(#[from] pub std::io::Error);
}

atomos_error::error! {
    /// A tuple struct that hands its cause on.
    #[error(transparent)]
    #[derive(Debug)]
    pub struct Handed(#[from] Locked);
}

atomos_error::error! {
    /// A tuple struct whose fields are its message's.
    #[error("{0} of {1}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Counted(u32, u32);
}

atomos_error::error! {
    /// A generic enum whose `Display` is written out, made from its cause.
    #[derive(Debug)]
    pub enum Failed<'a, E: std::error::Error + 'static>
    where
        E: fmt::Debug,
    {
        /// The step's own refusal.
        Refused(#[from] E),
        /// A name.
        Named {
            /// The name.
            name: &'a str,
        },
        /// Handed on.
        #[error(transparent)]
        Inner(Inner),
    }
}

impl<E: std::error::Error + 'static> fmt::Display for Failed<'_, E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(_) => formatter.write_str("the step was refused"),
            Self::Named { name } => write!(formatter, "the step {name} failed"),
            Self::Inner(inner) => fmt::Display::fmt(inner, formatter),
        }
    }
}

atomos_error::error! {
    /// A generic struct whose `Display` is written out.
    #[derive(Debug)]
    pub struct Waited<T> {
        /// What was waited for.
        pub what: T,
        /// Why the wait ended.
        #[source]
        pub cause: std::io::Error,
    }
}

impl<T: fmt::Display> fmt::Display for Waited<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "the wait for {} ended", self.what)
    }
}

atomos_error::error! {
    /// A generic tuple struct whose `Display` is written out.
    #[derive(Debug)]
    pub struct Held<T>(pub T);
}

impl<T> fmt::Display for Held<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the value is held")
    }
}

atomos_error::error! {
    /// A generic enum without bounds of its own: what its `Error` needs of
    /// its parameters bounds that impl alone.
    #[derive(Debug)]
    pub enum Unasked<E, S> {
        /// The subject's own error, its cause.
        Subject(#[source] E),
        /// An error handed on whole.
        #[error(transparent)]
        Handed(S),
        /// An error handed on by its name.
        #[error(transparent)]
        Named {
            /// It.
            inner: S,
        },
        /// A cause the value is made from.
        Made {
            /// It.
            #[from]
            cause: Inner,
        },
        /// Nothing beneath it.
        Nothing,
    }
}

impl<E, S: fmt::Display> fmt::Display for Unasked<E, S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Subject(_) => formatter.write_str("the subject did not resolve"),
            Self::Handed(inner) | Self::Named { inner } => fmt::Display::fmt(inner, formatter),
            Self::Made { .. } => formatter.write_str("it was made"),
            Self::Nothing => formatter.write_str("nothing"),
        }
    }
}

atomos_error::error! {
    /// A unit struct whose `Display` is written out.
    #[derive(Debug)]
    pub struct Written;
}

impl fmt::Display for Written {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("written out")
    }
}

fn quoted(text: &str) -> String {
    format!("'{text}'")
}

fn io(text: &str) -> std::io::Error {
    std::io::Error::other(text.to_owned())
}

#[test]
fn a_unit_variant_says_its_literal_with_what_it_names() {
    assert_eq!(Unread::Empty.to_string(), "the file is empty");
    assert_eq!(Unread::Long.to_string(), "a name is longer than 64 bytes");
    assert_eq!(Unread::Brace.to_string(), "a { opens no block");
    assert!(Unread::Empty.source().is_none());
}

#[test]
fn named_fields_are_said_by_their_names_and_the_cause_is_the_source() {
    let opened = Unread::Opened {
        path: "/etc/a".to_owned(),
        line: 3,
        cause: io("gone"),
    };
    assert_eq!(
        said(&opened),
        "the settings at /etc/a could not be opened at line 3: gone"
    );
    let short = Unread::Short {
        read: 2,
        lines: vec![String::new(); 5],
        kept: 1,
    };
    assert_eq!(short.to_string(), "2 of 5 lines read");
    assert!(short.source().is_none());
    let missing = Unread::Missing {
        path: PathBuf::from("/run/x"),
    };
    assert_eq!(missing.to_string(), "nothing at /run/x");
}

#[test]
fn a_tuple_s_fields_are_said_by_their_place_and_its_cause_is_the_source() {
    let line = Unread::Line(7, "a tab".to_owned(), io("broken"));
    assert_eq!(said(&line), "line 7 holds \"a tab\": broken");
    assert_eq!(
        Counted(1, 2).to_string(),
        "1 of 2",
        "a tuple struct's fields by their place"
    );
    assert!(Counted(1, 2).source().is_none());
}

#[test]
fn a_tuple_s_fields_named_in_arguments_are_its_bound_fields() {
    assert_eq!(
        Unread::Unknown("fact".to_owned()).to_string(),
        "the FACT is not known"
    );
    let placed = Unread::Placed("a".to_owned(), (4, 5), true, PathBuf::from("/b"));
    assert_eq!(placed.to_string(), "'a' at 4: kept, beside /b");
    let lost = Unread::Placed("c".to_owned(), (6, 7), false, PathBuf::from("/d"));
    assert_eq!(lost.to_string(), "'c' at 6: lost, beside /d");
}

#[test]
fn a_transparent_variant_hands_on_its_field_s_message_and_cause() {
    let bytes = std::hint::black_box([0xff_u8]);
    let text = std::str::from_utf8(&bytes)
        .map_err(Unread::from)
        .unwrap_err();
    let utf8 = std::str::from_utf8(&bytes).unwrap_err();
    assert_eq!(text.to_string(), utf8.to_string());
    assert!(text.source().is_none());
    let number = "x".parse::<u8>().map_err(Unread::from).unwrap_err();
    assert_eq!(number.to_string(), "invalid digit found in string");
    let handed = Handed::from(Locked {
        name: "home".to_owned(),
        cause: Inner,
    });
    assert_eq!(handed.to_string(), "the vault home does not open");
    assert_eq!(
        handed.source().map(ToString::to_string).as_deref(),
        Some("the inner store is full")
    );
}

#[test]
fn a_cause_behind_a_box_or_an_arc_is_the_source() {
    let boxed = Unread::Boxed(Box::new(io("boxed")));
    assert_eq!(said(&boxed), "the reader stopped: boxed");
    let shared = Unread::Shared(Arc::new(io("shared")));
    assert_eq!(said(&shared), "the reader stopped for all: shared");
    let stored = Unread::Stored { cause: Inner };
    assert_eq!(said(&stored), "the store refused: the inner store is full");
}

#[test]
fn a_cause_that_may_not_be_there_is_the_source_where_it_is() {
    let archive = Maybe::Archive(Some(Box::new(io("full"))));
    assert_eq!(said(&archive), "the archive stopped: full");
    assert!(Maybe::Archive(None).source().is_none());
    assert_eq!(
        said(&Maybe::Index(Some(io("gone")))),
        "the index stopped: gone"
    );
    assert!(Maybe::Index(None).source().is_none());
    let window = Maybe::Window(Box::new(io("closed")));
    assert_eq!(said(&window), "the window stopped: closed");
}

#[test]
fn a_struct_says_its_message_and_is_made_from_its_cause() {
    let locked = Locked {
        name: "home".to_owned(),
        cause: Inner,
    };
    assert_eq!(
        said(&locked),
        "the vault home does not open: the inner store is full"
    );
    let keyless = Keyless::from(io("no key"));
    assert_eq!(said(&keyless), "the key could not be read: no key");
}

#[test]
fn a_type_whose_display_is_written_out_gets_its_error_and_from_alone() {
    let refused: Failed<'_, Inner> = Failed::from(Inner);
    assert_eq!(
        said(&refused),
        "the step was refused: the inner store is full"
    );
    let named: Failed<'_, Inner> = Failed::Named { name: "boot" };
    assert_eq!(said(&named), "the step boot failed");
    let inner: Failed<'_, Locked> = Failed::Inner(Inner);
    assert_eq!(said(&inner), "the inner store is full");
    let waited = Waited {
        what: 3,
        cause: io("late"),
    };
    assert_eq!(said(&waited), "the wait for 3 ended: late");
    assert!(Held(1).source().is_none());
    assert_eq!(Held(1).to_string(), "the value is held");
    assert!(Written.source().is_none());
    assert_eq!(Written.to_string(), "written out");
    let subject: Unasked<Inner, Locked> = Unasked::Subject(Inner);
    assert_eq!(
        said(&subject),
        "the subject did not resolve: the inner store is full"
    );
    let locked = || Locked {
        name: "a".to_owned(),
        cause: Inner,
    };
    let handed: Unasked<Inner, Locked> = Unasked::Handed(locked());
    assert_eq!(
        said(&handed),
        "the vault a does not open: the inner store is full"
    );
    let named: Unasked<Inner, Locked> = Unasked::Named { inner: locked() };
    assert_eq!(
        said(&named),
        "the vault a does not open: the inner store is full"
    );
    let made: Unasked<Inner, Locked> = Unasked::from(Inner);
    assert_eq!(said(&made), "it was made: the inner store is full");
    // A parameter that is no error makes a value all the same, which only
    // has no `Error`.
    let plain: Unasked<u8, String> = Unasked::Nothing;
    assert_eq!(plain.to_string(), "nothing");
}
