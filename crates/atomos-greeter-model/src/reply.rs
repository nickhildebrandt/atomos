// SPDX-License-Identifier: GPL-3.0-or-later

//! The login daemon's interface as the greeter speaks it: the calls it
//! makes ([`Request`]), and each reply read for the call it answers
//! ([`read`]).
//!
//! Varlink answers the calls of a connection in their order, one reply
//! each, and a reply names no call: what it answers is known only from the
//! call it follows. So a reply is read for the call awaited ([`Asked`]),
//! and what that call cannot be answered with is refused whole. The
//! interface is `crates/atomos-login/data/de.ts13.atomos.Login.varlink`; the
//! greeter speaks it by its own reader, depending on no crate of the
//! daemon's, and its tests hold the reader to the daemon's own replies.
//!
//! The message around a reply -- the JSON object, its NUL, `error` and
//! `continues` -- is `atomos-varlink`'s to read (decision 0136); this reads
//! what that reader hands over: the error's name and the parameters.
//!
//! **Bounds.** What a reply carries is cut to what a person can be shown,
//! never refused for its length: a stack whose modules say much would
//! otherwise keep its person out for good. The message itself is bounded
//! by the connection (64 KiB); within it, the list keeps at most
//! [`people::MOST_PEOPLE`] persons in its order, and none it could not show
//! ([`Person::bounded`]) or that the daemon named twice -- those type their
//! account after "Not listed?"; a step keeps its last [`MOST_NOTES`] notes,
//! PAM's most messages in one call (`PAM_MAX_NUM_MSG`), the daemon's own
//! last among them; a note or a prompt is cut to [`LONGEST_TEXT`] bytes,
//! PAM's longest message (`PAM_MAX_MSG_SIZE`), its end marked; and a wait
//! is at most [`LONGEST_WAIT`] seconds, the longest the password policy
//! makes an account wait (decision 0270), after which the daemon is asked
//! again.

use atomos_json::{Map, Value};
use serde::Deserialize;

use crate::people::{self, Person};

/// The interface's name.
pub(crate) const INTERFACE: &str = atomos_namespace::reverse_domain!("Login");

/// The most notes a step carries: PAM's most messages in one call of a
/// conversation (`PAM_MAX_NUM_MSG`).
pub const MOST_NOTES: usize = 32;

/// The longest note or prompt, in bytes: PAM's longest message
/// (`PAM_MAX_MSG_SIZE`).
pub const LONGEST_TEXT: usize = 512;

/// The longest wait after failures, in seconds: an hour (decision 0270).
pub const LONGEST_WAIT: u64 = 3600;

/// A call the greeter makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// `ListPeople`.
    ListPeople,
    /// `Begin`, for the account.
    Begin(String),
    /// `Answer`, with what is typed in the entry, which the program takes
    /// from it and writes itself: never the model's.
    Answer,
    /// `Cancel`.
    Cancel,
    /// `StartSession`.
    StartSession,
}

impl Request {
    /// The method's name, of the interface's: `de.ts13.atomos.Login.Begin`.
    #[must_use]
    pub fn method(&self) -> String {
        format!("{INTERFACE}.{}", self.asked().member())
    }

    /// Its parameters, but an answer's, which the program writes itself.
    #[must_use]
    pub fn parameters(&self) -> Map<String, Value> {
        let mut parameters = Map::new();
        if let Self::Begin(account) = self {
            parameters.insert("account".to_owned(), Value::String(account.clone()));
        }
        parameters
    }

    /// Which call it is, as its reply is read.
    #[must_use]
    pub(crate) const fn asked(&self) -> Asked {
        match self {
            Self::ListPeople => Asked::ListPeople,
            Self::Begin(_) => Asked::Begin,
            Self::Answer => Asked::Answer,
            Self::Cancel => Asked::Cancel,
            Self::StartSession => Asked::StartSession,
        }
    }
}

/// The call a reply answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asked {
    /// `ListPeople`, answered with the people.
    ListPeople,
    /// `Begin`, answered with a step.
    Begin,
    /// `Answer`, answered with a step.
    Answer,
    /// `Cancel`, answered with nothing.
    Cancel,
    /// `StartSession`, answered with nothing.
    StartSession,
}

impl Asked {
    /// Every call, for a reader that tries each.
    pub const ALL: [Self; 5] = [
        Self::ListPeople,
        Self::Begin,
        Self::Answer,
        Self::Cancel,
        Self::StartSession,
    ];

    /// The method's name within the interface.
    #[must_use]
    pub const fn member(self) -> &'static str {
        match self {
            Self::ListPeople => "ListPeople",
            Self::Begin => "Begin",
            Self::Answer => "Answer",
            Self::Cancel => "Cancel",
            Self::StartSession => "StartSession",
        }
    }
}

/// What kind of line a note is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NoteKind {
    /// An error PAM's modules said.
    Error,
    /// A line PAM's modules said.
    Information,
}

/// A line PAM's modules said, shown and not answered.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Note {
    /// Its kind.
    pub kind: NoteKind,
    /// Its text, in the language PAM's module said it in.
    pub text: String,
}

/// How a prompt's answer is typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PromptStyle {
    /// Hidden: a password.
    Secret,
    /// Shown: a name, a code a device shows.
    Visible,
}

/// What PAM's modules ask.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prompt {
    /// How the answer is typed.
    pub style: PromptStyle,
    /// The prompt, PAM's words.
    pub text: String,
}

/// How far an authentication is.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// What PAM's modules said since the last step.
    pub notes: Vec<Note>,
    /// What they ask now; none once the person is authenticated.
    #[serde(default)]
    pub prompt: Option<Prompt>,
}

/// An error of the interface's a call was answered with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// `NotPermitted`: the greeter is not the greeter to the daemon.
    NotPermitted,
    /// `NoSuchPerson`: no person of the machine has the account.
    NoSuchPerson,
    /// `AuthenticationFailed`, with what PAM's modules said.
    AuthenticationFailed(Vec<Note>),
    /// `LockedOut`: the account's next attempt is taken in so many seconds.
    LockedOut(u64),
    /// `Unavailable`: the daemon failed closed.
    Unavailable,
    /// `NotAuthenticating`: an answer or a cancel with no authentication
    /// under way.
    NotAuthenticating,
    /// `NotAuthenticated`: a session asked for before the person was
    /// authenticated.
    NotAuthenticated,
    /// `SessionFailed`: systemd did not start the session.
    SessionFailed,
}

/// A reply, read for its call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// `ListPeople`'s: the persons, in the order the daemon listed them.
    People(Vec<Person>),
    /// `Begin`'s and `Answer`'s.
    Step(Step),
    /// `Cancel`'s and `StartSession`'s: nothing.
    Done,
    /// An error of the interface's.
    Refused(Refusal),
}

atomos_error::error! {
    /// Why a reply is not one its call can be answered with.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unreadable {
        /// The parameters are not those of the call's reply, or of the error.
        #[error("the reply to {0} is not the interface's")]
        Shape(&'static str),
        /// An error of another interface's -- Varlink's own, which says the
        /// greeter's call was not the daemon's -- or none the interface has.
        #[error(
            "the reply to {asked} is the error {error}, which the interface does not answer it with"
        )]
        Error {
            /// The call.
            asked: &'static str,
            /// The error's name.
            error: String,
        },
    }
}

/// The parameters of `ListPeople`'s reply.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct People {
    people: Vec<Person>,
}

/// The parameters of `Begin`'s and `Answer`'s reply.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stepped {
    step: Step,
}

/// The parameters of `Cancel`'s and `StartSession`'s reply, and of the
/// errors without any.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Nothing {}

/// The parameters of `NoSuchPerson`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Account {
    #[expect(
        dead_code,
        reason = "the account is read to hold the error to its shape; the greeter knows whom it named"
    )]
    account: String,
}

/// The parameters of `AuthenticationFailed`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Failed {
    notes: Vec<Note>,
}

/// The parameters of `LockedOut`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Waits {
    seconds: u64,
}

/// `parameters` read as `T`, or refused as the reply to `asked`.
fn shaped<T: for<'de> Deserialize<'de>>(
    asked: Asked,
    parameters: Map<String, Value>,
) -> Result<T, Unreadable> {
    atomos_json::from_value(Value::Object(parameters))
        .map_err(|_| Unreadable::Shape(asked.member()))
}

/// `text` cut to [`LONGEST_TEXT`] bytes, at a character's end, where it is
/// longer: its end marked by an ellipsis within the bound.
fn cut(mut text: String) -> String {
    if text.len() > LONGEST_TEXT {
        text.truncate(text.floor_char_boundary(LONGEST_TEXT - ELLIPSIS.len_utf8()));
        text.push(ELLIPSIS);
    }
    text
}

/// What marks a text cut short.
const ELLIPSIS: char = '\u{2026}';

/// `notes` within PAM's bounds: the last [`MOST_NOTES`], each cut.
fn kept(mut notes: Vec<Note>) -> Vec<Note> {
    notes.drain(..notes.len().saturating_sub(MOST_NOTES));
    notes
        .into_iter()
        .map(|note| Note {
            kind: note.kind,
            text: cut(note.text),
        })
        .collect()
}

/// `people` as the list shows them: those it can show, each account once,
/// in the list's order, at most [`people::MOST_PEOPLE`].
fn listed(people: Vec<Person>) -> Vec<Person> {
    let mut shown: Vec<Person> = Vec::with_capacity(people.len().min(people::MOST_PEOPLE));
    for person in people {
        if person.bounded()
            && shown
                .iter()
                .all(|earlier| earlier.account != person.account)
        {
            shown.push(person);
        }
    }
    let mut ordered = people::ordered(shown);
    ordered.truncate(people::MOST_PEOPLE);
    ordered
}

/// The reply to `asked` whose error is `error` -- none for a reply that
/// succeeded -- and whose parameters are `parameters`, as Varlink's reader
/// handed them over.
///
/// # Errors
///
/// [`Unreadable`] for a reply the call cannot be answered with: other
/// parameters than the call's or the error's, or an error of another
/// interface's.
pub fn read(
    asked: Asked,
    error: Option<&str>,
    parameters: Map<String, Value>,
) -> Result<Reply, Unreadable> {
    let member = asked.member();
    let Some(error) = error else {
        return match asked {
            Asked::ListPeople => {
                let People { people } = shaped(asked, parameters)?;
                Ok(Reply::People(listed(people)))
            }
            Asked::Begin | Asked::Answer => {
                let Stepped { step } = shaped(asked, parameters)?;
                Ok(Reply::Step(Step {
                    notes: kept(step.notes),
                    prompt: step.prompt.map(|prompt| Prompt {
                        style: prompt.style,
                        text: cut(prompt.text),
                    }),
                }))
            }
            Asked::Cancel | Asked::StartSession => {
                let Nothing {} = shaped(asked, parameters)?;
                Ok(Reply::Done)
            }
        };
    };
    let refused = |refusal| Ok(Reply::Refused(refusal));
    let name = error
        .strip_prefix(INTERFACE)
        .and_then(|name| name.strip_prefix('.'));
    match name {
        Some("AuthenticationFailed") => {
            let Failed { notes } = shaped(asked, parameters)?;
            refused(Refusal::AuthenticationFailed(kept(notes)))
        }
        Some("LockedOut") => {
            let Waits { seconds } = shaped(asked, parameters)?;
            refused(Refusal::LockedOut(seconds.min(LONGEST_WAIT)))
        }
        Some("NoSuchPerson") => {
            let _: Account = shaped(asked, parameters)?;
            refused(Refusal::NoSuchPerson)
        }
        Some(
            name @ ("NotPermitted" | "Unavailable" | "NotAuthenticating" | "NotAuthenticated"
            | "SessionFailed"),
        ) => {
            let Nothing {} = shaped(asked, parameters)?;
            refused(match name {
                "NotPermitted" => Refusal::NotPermitted,
                "Unavailable" => Refusal::Unavailable,
                "NotAuthenticating" => Refusal::NotAuthenticating,
                "NotAuthenticated" => Refusal::NotAuthenticated,
                _ => Refusal::SessionFailed,
            })
        }
        _ => Err(Unreadable::Error {
            asked: member,
            error: error.to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use atomos_json::{Map, Value, json};
    use proptest::prelude::*;

    use super::{
        Asked, ELLIPSIS, INTERFACE, LONGEST_TEXT, LONGEST_WAIT, MOST_NOTES, Note, NoteKind, Prompt,
        PromptStyle, Refusal, Reply, Request, Step, Unreadable, cut, read,
    };
    use crate::people::{LONGEST_ACCOUNT, MOST_PEOPLE, Person};

    fn object(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(object) => object,
            _ => Map::new(),
        }
    }

    fn answered(asked: Asked, parameters: Value) -> Result<Reply, Unreadable> {
        read(asked, None, object(parameters))
    }

    fn refused(asked: Asked, name: &str, parameters: Value) -> Result<Reply, Unreadable> {
        read(
            asked,
            Some(&format!("{INTERFACE}.{name}")),
            object(parameters),
        )
    }

    #[test]
    fn each_call_is_written_by_its_name_with_its_parameters() {
        let cases = [
            (Request::ListPeople, "ListPeople", json!({})),
            (
                Request::Begin("alice".to_owned()),
                "Begin",
                json!({"account": "alice"}),
            ),
            (Request::Answer, "Answer", json!({})),
            (Request::Cancel, "Cancel", json!({})),
            (Request::StartSession, "StartSession", json!({})),
        ];
        for (request, member, parameters) in cases {
            assert_eq!(request.method(), format!("{INTERFACE}.{member}"));
            assert_eq!(Value::Object(request.parameters()), parameters);
            assert_eq!(request.asked().member(), member);
        }
        assert_eq!(Asked::ALL.len(), 5);
    }

    /// Oracle: the interface's description -- each method's reply.
    #[test]
    fn each_reply_is_read_for_its_call() {
        assert_eq!(
            answered(
                Asked::ListPeople,
                json!({"people": [{"account": "alice", "name": "Alice"}]})
            ),
            Ok(Reply::People(vec![Person {
                account: "alice".to_owned(),
                name: "Alice".to_owned()
            }]))
        );
        let step = json!({"step": {
            "notes": [{"kind": "information", "text": "Welcome"}, {"kind": "error", "text": "Expires soon"}],
            "prompt": {"style": "secret", "text": "Password: "},
        }});
        let read_step = Step {
            notes: vec![
                Note {
                    kind: NoteKind::Information,
                    text: "Welcome".to_owned(),
                },
                Note {
                    kind: NoteKind::Error,
                    text: "Expires soon".to_owned(),
                },
            ],
            prompt: Some(Prompt {
                style: PromptStyle::Secret,
                text: "Password: ".to_owned(),
            }),
        };
        for asked in [Asked::Begin, Asked::Answer] {
            assert_eq!(
                answered(asked, step.clone()),
                Ok(Reply::Step(read_step.clone()))
            );
        }
        assert_eq!(
            answered(
                Asked::Answer,
                json!({"step": {"notes": [], "prompt": {"style": "visible", "text": "Code"}}})
            ),
            Ok(Reply::Step(Step {
                notes: Vec::new(),
                prompt: Some(Prompt {
                    style: PromptStyle::Visible,
                    text: "Code".to_owned()
                })
            }))
        );
        assert_eq!(
            answered(Asked::Answer, json!({"step": {"notes": []}})),
            Ok(Reply::Step(Step {
                notes: Vec::new(),
                prompt: None
            }))
        );
        for asked in [Asked::Cancel, Asked::StartSession] {
            assert_eq!(answered(asked, json!({})), Ok(Reply::Done));
        }
    }

    /// Oracle: the interface's errors, each with its parameters.
    #[test]
    fn each_error_of_the_interface_is_read_with_its_parameters() {
        let cases = [
            ("NotPermitted", json!({}), Refusal::NotPermitted),
            (
                "NoSuchPerson",
                json!({"account": "x"}),
                Refusal::NoSuchPerson,
            ),
            (
                "AuthenticationFailed",
                json!({"notes": [{"kind": "error", "text": "No."}]}),
                Refusal::AuthenticationFailed(vec![Note {
                    kind: NoteKind::Error,
                    text: "No.".to_owned(),
                }]),
            ),
            ("LockedOut", json!({"seconds": 30}), Refusal::LockedOut(30)),
            ("Unavailable", json!({}), Refusal::Unavailable),
            ("NotAuthenticating", json!({}), Refusal::NotAuthenticating),
            ("NotAuthenticated", json!({}), Refusal::NotAuthenticated),
            ("SessionFailed", json!({}), Refusal::SessionFailed),
        ];
        for (name, parameters, refusal) in cases {
            assert_eq!(
                refused(Asked::Begin, name, parameters),
                Ok(Reply::Refused(refusal)),
                "{name}"
            );
        }
    }

    /// Partitions of what is not the interface's: a reply of another call,
    /// a field more, a field missing, a field of another type, an error of
    /// another interface or none it has.
    #[test]
    fn what_a_call_cannot_be_answered_with_is_refused_whole() {
        let shape = |asked: Asked| Err(Unreadable::Shape(asked.member()));
        assert_eq!(
            answered(Asked::ListPeople, json!({"step": {"notes": []}})),
            shape(Asked::ListPeople)
        );
        assert_eq!(
            answered(Asked::Begin, json!({"people": []})),
            shape(Asked::Begin)
        );
        assert_eq!(answered(Asked::Answer, json!({})), shape(Asked::Answer));
        assert_eq!(
            answered(Asked::Cancel, json!({"step": {"notes": []}})),
            shape(Asked::Cancel)
        );
        assert_eq!(
            answered(Asked::Begin, json!({"step": {"notes": [], "extra": 1}})),
            shape(Asked::Begin)
        );
        assert_eq!(
            answered(
                Asked::Begin,
                json!({"step": {"notes": [{"kind": "warning", "text": "x"}]}})
            ),
            shape(Asked::Begin)
        );
        assert_eq!(
            answered(Asked::ListPeople, json!({"people": [{"account": "a"}]})),
            shape(Asked::ListPeople)
        );
        assert_eq!(
            refused(Asked::Begin, "LockedOut", json!({"seconds": -1})),
            shape(Asked::Begin)
        );
        assert_eq!(
            refused(Asked::Begin, "LockedOut", json!({})),
            shape(Asked::Begin)
        );
        assert_eq!(
            refused(Asked::Begin, "NoSuchPerson", json!({})),
            shape(Asked::Begin)
        );
        assert_eq!(
            refused(Asked::Answer, "AuthenticationFailed", json!({})),
            shape(Asked::Answer)
        );
        assert_eq!(
            refused(Asked::Answer, "Unavailable", json!({"why": 1})),
            shape(Asked::Answer)
        );
        for name in [
            "org.varlink.service.InvalidParameter",
            "de.ts13.atomos.Login.Unknown",
            "de.ts13.atomos.LoginX.Unavailable",
            "de.ts13.atomos.Login",
        ] {
            assert_eq!(
                read(Asked::Cancel, Some(name), Map::new()),
                Err(Unreadable::Error {
                    asked: "Cancel",
                    error: name.to_owned()
                }),
                "{name}"
            );
        }
    }

    /// Boundaries of each bound: at it, and one past it, which is cut to
    /// it and never refused.
    #[test]
    fn a_reply_beyond_the_bounds_is_cut_to_them() {
        let people = |count: usize| json!({"people": (0..count).map(|index| json!({"account": format!("p{index:04}"), "name": ""})).collect::<Vec<_>>()});
        let listed = |parameters: Value| match answered(Asked::ListPeople, parameters) {
            Ok(Reply::People(people)) => people,
            other => panic!("{other:?}"),
        };
        assert_eq!(listed(people(MOST_PEOPLE)).len(), MOST_PEOPLE);
        let many = listed(people(MOST_PEOPLE + 1));
        assert_eq!(many.len(), MOST_PEOPLE);
        assert_eq!(
            many.last().map(|person| person.account.as_str()),
            Some("p0511")
        );
        // A person the list cannot show is left for "Not listed?"; an
        // account named twice is listed once, as first named.
        assert_eq!(
            listed(json!({"people": [
                {"account": "", "name": "Nobody"},
                {"account": "a", "name": "A"},
                {"account": "a", "name": "B"},
                {"account": "b".repeat(LONGEST_ACCOUNT + 1), "name": ""},
            ]})),
            [Person {
                account: "a".to_owned(),
                name: "A".to_owned()
            }]
        );
        let notes = |count: usize, length: usize| {
            (0..count)
                .map(|index| json!({"kind": "information", "text": format!("{index:02}{}", "n".repeat(length.saturating_sub(2)))}))
                .collect::<Vec<_>>()
        };
        let step = |parameters: Value, asked: Asked| match answered(asked, parameters) {
            Ok(Reply::Step(step)) => step,
            other => panic!("{other:?}"),
        };
        let full = step(
            json!({"step": {"notes": notes(MOST_NOTES, LONGEST_TEXT)}}),
            Asked::Begin,
        );
        assert_eq!(full.notes.len(), MOST_NOTES);
        assert!(
            full.notes
                .iter()
                .all(|note| note.text.len() == LONGEST_TEXT && !note.text.ends_with('\u{2026}'))
        );
        // The last notes are kept: the daemon's own comes last.
        let more = step(
            json!({"step": {"notes": notes(MOST_NOTES + 1, 4)}}),
            Asked::Begin,
        );
        assert_eq!(more.notes.len(), MOST_NOTES);
        assert!(more.notes[0].text.starts_with("01"));
        // A text past the bound is cut at a character's end and marked.
        let long = step(
            json!({"step": {"notes": [{"kind": "error", "text": "\u{e4}".repeat(LONGEST_TEXT)}]}}),
            Asked::Begin,
        );
        assert!(long.notes[0].text.len() <= LONGEST_TEXT);
        assert!(long.notes[0].text.ends_with("\u{e4}\u{2026}"));
        let prompt = |length: usize| json!({"step": {"notes": [], "prompt": {"style": "secret", "text": "p".repeat(length)}}});
        let text = |parameters: Value| {
            step(parameters, Asked::Answer)
                .prompt
                .map_or_default(|prompt| prompt.text)
        };
        assert_eq!(text(prompt(LONGEST_TEXT)), "p".repeat(LONGEST_TEXT));
        assert_eq!(
            text(prompt(LONGEST_TEXT + 1)),
            format!("{}\u{2026}", "p".repeat(LONGEST_TEXT - 3))
        );
        assert_eq!(
            refused(
                Asked::Answer,
                "AuthenticationFailed",
                json!({"notes": notes(MOST_NOTES + 1, 4)})
            )
            .map(|reply| match reply {
                Reply::Refused(Refusal::AuthenticationFailed(notes)) => notes.len(),
                _ => 0,
            }),
            Ok(MOST_NOTES)
        );
        assert_eq!(
            refused(Asked::Begin, "LockedOut", json!({"seconds": LONGEST_WAIT})),
            Ok(Reply::Refused(Refusal::LockedOut(LONGEST_WAIT)))
        );
        assert_eq!(
            refused(
                Asked::Begin,
                "LockedOut",
                json!({"seconds": LONGEST_WAIT + 1})
            ),
            Ok(Reply::Refused(Refusal::LockedOut(LONGEST_WAIT)))
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever parameters come, with whatever error, they are read as
        /// a reply or refused, and never more than that.
        #[test]
        fn any_parameters_are_a_reply_or_refused(
            text in "\\PC{0,200}",
            error in proptest::option::of("[A-Za-z.]{0,40}"),
            asked in 0..5_usize,
        ) {
            if let Ok(Value::Object(parameters)) = atomos_json::from_str::<Value>(&text) {
                let _ = read(Asked::ALL[asked], error.as_deref(), parameters);
            }
        }

        /// A step carries what PAM's module said, whole.
        #[test]
        fn any_note_within_the_bound_is_carried_whole(text in "\\PC{0,100}") {
            let read = answered(Asked::Begin, json!({"step": {"notes": [{"kind": "error", "text": text}]}}));
            let carried = matches!(read, Ok(Reply::Step(Step { ref notes, .. })) if notes[0].text == text);
            prop_assert!(carried);
        }

        /// A text longer than the bound keeps the longest beginning of it
        /// that is whole characters and leaves room for the ellipsis after
        /// it; one within the bound is kept whole. Technique: property,
        /// texts about as long as the bound ending in any characters.
        /// Oracle: invariant.
        #[test]
        fn a_long_text_keeps_the_longest_whole_characters_before_its_ellipsis(
            short in 0usize..8,
            tail in "\\PC{0,8}",
        ) {
            let text = format!("{}{tail}", "t".repeat(LONGEST_TEXT - short));
            let made = cut(text.clone());
            prop_assert!(made.len() <= LONGEST_TEXT);
            if text.len() <= LONGEST_TEXT {
                prop_assert_eq!(made, text);
            } else {
                let kept = made.strip_suffix(ELLIPSIS).expect("an ellipsis");
                let room = LONGEST_TEXT - ELLIPSIS.len_utf8();
                prop_assert!(text.starts_with(kept));
                let next = text[kept.len()..].chars().next();
                prop_assert!(next.is_none_or(|next| kept.len() + next.len_utf8() > room));
            }
        }
    }
}
