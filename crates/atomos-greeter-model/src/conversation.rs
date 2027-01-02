// SPDX-License-Identifier: GPL-3.0-or-later

//! The login screen as one state machine: GNOME's `LoginDialog` and its
//! `AuthPrompt` (`js/gdm/loginDialog.js`, `authPrompt.js`, `util.js`;
//! 48.7, checked against `main`) over the login daemon's interface.
//!
//! Each [`Event`] -- a reply of the daemon's, the connection lost, an act of
//! the person's, time passing -- gives a [`Reaction`]: the call to make
//! next, where one is to be made, and the [`Screen`] to show, where what is
//! shown changed. One call is awaited at a time ([`Conversation::awaited`]),
//! as Varlink answers a connection's calls in their order and names none.
//!
//! GNOME's rules, kept:
//!
//! - the list of people first; a person chosen begins their
//!   authentication, "Not listed?" asks for an account by name; with nobody
//!   to list, the name is asked at once and there is no way back;
//! - a prompt shows the entry, empty, its hint PAM's own word -- its last
//!   colon and the spaces around it taken away, or the translated
//!   "Password" where PAM asks `Password:` -- what is typed hidden where
//!   PAM asks for a secret;
//! - a failure says what PAM's modules said, or "Sorry, that didn't work.
//!   Please try again.", and begins again for the same person; after
//!   [`ALLOWED_FAILURES`] in a row, the message is read and the list is
//!   shown again (`allowed-failures`);
//! - an authentication that succeeds shows what the modules said for as
//!   long as it takes to read, and then starts the session (`finish`);
//! - the back button and Escape end the authentication and go back to the
//!   list, but once the person is authenticated;
//! - a message stays at least [`SHORTEST_READING`], longer by
//!   [`READING_PER_CHARACTER`] (`util.js`, as `main` has it).
//!
//! **The entry is empty on every change.** A [`Screen`] carries no text of
//! the entry, and the program shows every screen with its entry emptied:
//! every change of the state gives a screen, so every change empties the
//! entry -- a person chosen or gone back from, a prompt answered, a
//! failure, a wait, a cancel, the session started, the connection lost.
//! What is typed reaches no state of the model: [`Event::Answered`] says
//! only that an answer was given.
//!
//! **Departures.** The daemon makes an account wait after failures
//! (decision 0270): its `LockedOut` is counted down on the screen, and the
//! authentication begins again once the wait is over. A reply the call
//! cannot have, a reply when none is awaited, a daemon gone or a reply too
//! late is [`Event::Lost`]: the greeter cannot connect again by itself --
//! the compositor handed it its one connection -- so it says
//! "Authentication error" for as long as it takes to read, and then ends,
//! for its unit to start it again ([`Finish::Unavailable`]). A session is
//! asked for only after a step without a prompt, the daemon's word that the
//! person is authenticated.

use std::time::{Duration, Instant};

use atomos_gettext::Message;

use crate::people::{self, Person};
use crate::reply::{Asked, Note, NoteKind, Prompt, PromptStyle, Refusal, Reply, Request, Step};
use crate::text;

/// How many failures in a row a person has before the list is shown again
/// (`org.gnome.login-screen allowed-failures`, 3).
pub const ALLOWED_FAILURES: u32 = 3;

/// The shortest time a message is shown before what follows it
/// (gnome-shell `main`, MR !4054).
pub const SHORTEST_READING: Duration = Duration::from_secs(2);

/// How long each character of a message adds to its reading
/// (`util.js`'s `USER_READ_TIME`).
pub const READING_PER_CHARACTER: Duration = Duration::from_millis(48);

/// The longest time a message is shown before what follows it: a
/// module's long words are read, and the daemon, which cuts a connection
/// silent for 150 s while an authentication is under way
/// (`docs/desktop/login.md`), is asked well within that.
pub(crate) const LONGEST_READING: Duration = Duration::from_secs(20);

/// How long a prompt waits for its answer before the attempt is cancelled
/// and the list shown again: within the daemon's own wait for an answer
/// (120 s), after which it ends the attempt itself.
pub(crate) const ANSWER_WITHIN: Duration = Duration::from_secs(100);

/// The longest account a person may type after "Not listed?", in bytes.
pub(crate) const LONGEST_TYPED_ACCOUNT: usize = people::LONGEST_ACCOUNT;

/// What happens to the login screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The daemon's reply to the call awaited, read for it.
    Replied(Reply),
    /// The connection ended, failed, or carried what the call awaited
    /// cannot be answered with, or no reply came in time.
    Lost,
    /// The person chose a person of the list, by index.
    Chose(usize),
    /// The person asked to name an account ("Not listed?").
    NotListed,
    /// The person typed an account's name and confirmed it.
    Named(String),
    /// The person confirmed what is typed in the entry, which the program
    /// writes to the daemon itself.
    Answered,
    /// The person went back: the back button, or Escape.
    Back,
    /// Time passed: a deadline the model gave ([`Conversation::deadline`]).
    Elapsed,
    /// logind refused what the person confirmed of the power menu: said on
    /// the message line as a warning ([`text::POWER_OFF_REFUSED`],
    /// [`text::RESTART_REFUSED`]), whatever page is shown, until the next
    /// line takes its place (the coordinator's addendum of 2026-12-28).
    PowerRefused(Message),
}

/// Which page the screen shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    /// Nothing yet: the people are asked for.
    Loading,
    /// The list of people, and "Not listed?".
    People,
    /// A person and the prompt.
    Prompt,
}

/// What a line of the screen shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shown {
    /// A message of the greeter's, translated by the program.
    Message(Message),
    /// What PAM's modules said, in the language they said it in.
    Said(String),
    /// The wait after failures, with the seconds left
    /// ([`text::WAITING`], [`text::time_left`]).
    Waiting(u64),
}

/// The entry of the prompt page: never with any text, which the program
/// empties as it shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its hint.
    pub hint: Shown,
    /// Whether what is typed is hidden.
    pub secret: bool,
    /// Whether it takes typing.
    pub open: bool,
}

/// The message line under the entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// Whether it is a warning (an error) or an information.
    pub warning: bool,
    /// What it shows.
    pub text: Shown,
}

/// What the screen shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Screen {
    /// The page.
    pub page: Page,
    /// Whether the list, and "Not listed?" below it, take a choice.
    pub people_open: bool,
    /// The person of the prompt; none where an account is asked by name.
    pub person: Option<Person>,
    /// The entry; none where nothing is to be typed.
    pub entry: Option<Entry>,
    /// The message line.
    pub line: Option<Line>,
    /// Whether the daemon is awaited: the spinner beside the entry.
    pub busy: bool,
    /// Whether the back button goes back.
    pub back: bool,
}

/// What an event gives: the call to make, and the screen to show where it
/// changed -- its entry emptied.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reaction {
    /// The call to make now.
    pub request: Option<Request>,
    /// The screen, where what is shown changed.
    pub screen: Option<Screen>,
}

/// How the greeter ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finish {
    /// The person's session is started and in front, the daemon's word:
    /// the greeter ends, and its unit with it.
    Started,
    /// The connection is gone and its message read: the greeter ends, for
    /// its unit to start it again with a new one.
    Unavailable,
}

/// What follows a message read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Then {
    /// The list of people.
    People,
    /// The session's start.
    Start,
}

/// Where the login screen is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    /// `ListPeople` awaited.
    Listing,
    /// The list shown.
    People,
    /// An account asked for by name.
    Naming,
    /// `Begin` awaited.
    Beginning(Person),
    /// A prompt shown, the entry open.
    Asking {
        /// Whose.
        person: Person,
        /// What it asks.
        prompt: Prompt,
        /// Until when it waits for the answer.
        until: Instant,
    },
    /// `Answer` awaited.
    Judging(Person),
    /// The person went back while `Begin` or `Answer` was awaited: its
    /// reply is awaited, and an authentication it left under way ended.
    Settling,
    /// `Cancel` awaited.
    Cancelling,
    /// A message read before what follows.
    Reading {
        /// Whose.
        person: Person,
        /// Until when.
        until: Instant,
        /// What follows.
        then: Then,
    },
    /// The account waits after failures.
    Waiting {
        /// Whose.
        person: Person,
        /// Until when.
        until: Instant,
    },
    /// `StartSession` awaited.
    Starting(Person),
    /// The session started.
    Started(Person),
    /// The connection is gone; its message read until then.
    Unavailable {
        /// Until when.
        until: Instant,
    },
    /// The connection is gone and its message read.
    Gone,
}

/// The login screen.
#[derive(Debug, Clone)]
pub struct Conversation {
    phase: Phase,
    /// The people of the list, in its order.
    people: Vec<Person>,
    /// The call awaited.
    awaited: Option<Asked>,
    /// The message line.
    line: Option<Line>,
    /// What the list of people says each time it is shown, where the
    /// greeter was told one ([`Conversation::telling`]).
    standing: Option<Message>,
    /// The person's failures in a row.
    failures: u32,
    /// Whether what is shown changed since the last reaction.
    changed: bool,
}

/// The reading time of `line`, at least [`SHORTEST_READING`] and at most
/// [`LONGEST_READING`].
fn reading(line: Option<&Line>) -> Duration {
    let characters = match line.map(|line| &line.text) {
        Some(Shown::Message(message)) => message.english(None).chars().count(),
        Some(Shown::Said(text)) => text.chars().count(),
        Some(Shown::Waiting(_)) | None => 0,
    };
    READING_PER_CHARACTER
        .saturating_mul(u32::try_from(characters).unwrap_or(u32::MAX))
        .clamp(SHORTEST_READING, LONGEST_READING)
}

/// The line of what PAM's modules said: their notes, one a line, a warning
/// where any is an error; none where they said nothing.
fn said(notes: &[Note]) -> Option<Line> {
    if notes.is_empty() {
        return None;
    }
    let text: Vec<&str> = notes.iter().map(|note| note.text.as_str()).collect();
    Some(Line {
        warning: notes.iter().any(|note| note.kind == NoteKind::Error),
        text: Shown::Said(text.join("\n")),
    })
}

/// A warning of the greeter's own.
const fn warning(message: Message) -> Line {
    Line {
        warning: true,
        text: Shown::Message(message),
    }
}

/// The entry's hint for PAM's prompt `text`: the translated "Password"
/// where PAM asks `Password:`, else its words without their last colon --
/// a full-width one too -- and the spaces around them.
#[must_use]
pub(crate) fn hint(text: &str) -> Shown {
    if text == "Password:" || text == "Password: " {
        return Shown::Message(text::PASSWORD);
    }
    let trimmed = text.trim_end_matches(' ');
    let trimmed = trimmed
        .strip_suffix(':')
        .or_else(|| trimmed.strip_suffix('\u{ff1a}'))
        .unwrap_or(trimmed);
    Shown::Said(trimmed.trim().to_owned())
}

/// The whole seconds left until `until` at `now`, a part of one counted
/// whole.
fn seconds_left(until: Instant, now: Instant) -> u64 {
    let left = until.saturating_duration_since(now);
    left.as_secs() + u64::from(left.subsec_nanos() > 0)
}

impl Default for Conversation {
    fn default() -> Self {
        Self::new()
    }
}

impl Conversation {
    /// The login screen as it starts: the people asked for. The first
    /// reaction is [`Conversation::start`]'s.
    #[must_use]
    pub fn new() -> Self {
        Self {
            phase: Phase::Listing,
            people: Vec::new(),
            awaited: None,
            line: None,
            standing: None,
            failures: 0,
            changed: true,
        }
    }

    /// The login screen that says `message`, where there is one, as a
    /// warning on its list of people each time the list is shown -- the
    /// people first listed, and again after a person went back --, until a
    /// line of its own takes its place: the automatic login that failed for
    /// good, which the login screen is started after (the coordinator's
    /// note of 2027-01-01 08:3x, [`text::AUTOMATIC_LOGIN_FAILED`]).
    #[must_use]
    pub const fn telling(mut self, message: Option<Message>) -> Self {
        self.standing = message;
        self
    }

    /// The first reaction: the people asked for, and the loading page.
    pub fn start(&mut self, now: Instant) -> Reaction {
        self.enter(Phase::Listing);
        self.reacted(Some(Request::ListPeople), now)
    }

    /// The people of the list, in its order.
    #[must_use]
    pub fn people(&self) -> &[Person] {
        &self.people
    }

    /// The call awaited, which the next reply is read for.
    #[must_use]
    pub const fn awaited(&self) -> Option<Asked> {
        self.awaited
    }

    /// When time passing changes something next: a message read, a second
    /// of a wait counted down. The program gives [`Event::Elapsed`] then.
    #[must_use]
    pub fn deadline(&self, now: Instant) -> Option<Instant> {
        match &self.phase {
            Phase::Reading { until, .. }
            | Phase::Asking { until, .. }
            | Phase::Unavailable { until } => Some(*until),
            Phase::Waiting { until, .. } => {
                // The next whole second of what is left, or its end.
                let left = until.saturating_duration_since(now);
                let fraction = Duration::from_nanos(u64::from(left.subsec_nanos()));
                let step = if fraction.is_zero() {
                    left.min(Duration::from_secs(1))
                } else {
                    fraction
                };
                Some(now + step)
            }
            _ => None,
        }
    }

    /// Whether an account is asked for by name: what is typed in the entry
    /// is [`Event::Named`], not an answer.
    #[must_use]
    pub fn naming(&self) -> bool {
        self.phase == Phase::Naming
    }

    /// Whether the connection is taken for lost: the greeter says so, and
    /// ends once it is read.
    #[must_use]
    pub const fn unavailable(&self) -> bool {
        matches!(self.phase, Phase::Unavailable { .. } | Phase::Gone)
    }

    /// How the greeter ends, once it does.
    #[must_use]
    pub const fn finished(&self) -> Option<Finish> {
        match self.phase {
            Phase::Started(_) => Some(Finish::Started),
            Phase::Gone => Some(Finish::Unavailable),
            _ => None,
        }
    }

    /// What `event` does at `now`.
    pub fn on(&mut self, event: Event, now: Instant) -> Reaction {
        let request = match event {
            Event::Lost => {
                self.lost(now);
                None
            }
            Event::Replied(reply) => self.replied(reply, now),
            Event::Elapsed => self.elapsed(now),
            Event::Chose(index) => self.chose(index),
            Event::NotListed => {
                if self.phase == Phase::People {
                    self.enter(Phase::Naming);
                }
                None
            }
            Event::Named(account) => self.named(&account),
            Event::Answered => self.answered(),
            Event::Back => self.back(),
            Event::PowerRefused(message) => {
                self.line = Some(warning(message));
                self.changed = true;
                None
            }
        };
        self.reacted(request, now)
    }

    /// The reaction: `request` sent -- awaited from now -- and the screen
    /// where it changed.
    fn reacted(&mut self, request: Option<Request>, now: Instant) -> Reaction {
        if let Some(request) = &request {
            self.awaited = Some(request.asked());
        }
        let screen = std::mem::take(&mut self.changed).then(|| self.screen(now));
        Reaction { request, screen }
    }

    /// The phase entered: what is shown changes, and with it the entry is
    /// emptied.
    fn enter(&mut self, phase: Phase) {
        self.phase = phase;
        self.changed = true;
    }

    /// The list shown again: no person, no failures, and no line but the
    /// one the greeter was told to say there.
    fn listed(&mut self) {
        self.line = self.standing.map(warning);
        self.failures = 0;
        self.enter(Phase::People);
    }

    /// `person`'s authentication begun.
    fn begin(&mut self, person: Person) -> Request {
        let account = person.account.clone();
        self.enter(Phase::Beginning(person));
        Request::Begin(account)
    }

    /// The connection is gone: said, and read, and then the end.
    fn lost(&mut self, now: Instant) {
        if matches!(
            self.phase,
            Phase::Started(_) | Phase::Unavailable { .. } | Phase::Gone
        ) {
            return;
        }
        self.awaited = None;
        self.line = Some(warning(text::AUTHENTICATION_ERROR));
        let until = now + reading(self.line.as_ref());
        self.enter(Phase::Unavailable { until });
    }

    /// A person of the list chosen.
    fn chose(&mut self, index: usize) -> Option<Request> {
        if self.phase != Phase::People {
            return None;
        }
        let person = self.people.get(index)?.clone();
        Some(self.begin(person))
    }

    /// An account named after "Not listed?".
    fn named(&mut self, account: &str) -> Option<Request> {
        let account = account.trim();
        if self.phase != Phase::Naming
            || account.is_empty()
            || account.len() > LONGEST_TYPED_ACCOUNT
        {
            return None;
        }
        self.line = None;
        self.failures = 0;
        Some(self.begin(Person::named(account)))
    }

    /// The prompt answered.
    fn answered(&mut self) -> Option<Request> {
        let Phase::Asking { person, .. } = &self.phase else {
            return None;
        };
        let person = person.clone();
        self.line = None;
        self.enter(Phase::Judging(person));
        Some(Request::Answer)
    }

    /// The person went back.
    fn back(&mut self) -> Option<Request> {
        match &self.phase {
            Phase::Naming if !self.people.is_empty() => self.listed(),
            Phase::Beginning(_) | Phase::Judging(_) => {
                self.line = None;
                self.enter(Phase::Settling);
            }
            Phase::Asking { .. } => return Some(self.cancelled()),
            Phase::Reading {
                then: Then::People, ..
            }
            | Phase::Waiting { .. } => self.listed(),
            _ => {}
        }
        None
    }

    /// Time passed.
    fn elapsed(&mut self, now: Instant) -> Option<Request> {
        match &self.phase {
            Phase::Reading {
                person,
                until,
                then,
            } if now >= *until => match then {
                Then::People => self.listed(),
                Then::Start => {
                    let person = person.clone();
                    self.enter(Phase::Starting(person));
                    return Some(Request::StartSession);
                }
            },
            Phase::Waiting { person, until } => {
                if now >= *until {
                    let person = person.clone();
                    self.line = None;
                    return Some(self.begin(person));
                }
                // A second of the wait is counted down.
                self.changed = true;
            }
            // A prompt left unanswered: ended, as going back ends it.
            Phase::Asking { until, .. } if now >= *until => return Some(self.cancelled()),
            Phase::Unavailable { until } if now >= *until => self.enter(Phase::Gone),
            _ => {}
        }
        None
    }

    /// The authentication under way at a prompt ended: `Cancel` called,
    /// the list shown once it is answered.
    fn cancelled(&mut self) -> Request {
        self.line = None;
        self.enter(Phase::Cancelling);
        Request::Cancel
    }

    /// A reply to the call awaited.
    fn replied(&mut self, reply: Reply, now: Instant) -> Option<Request> {
        let Some(asked) = self.awaited.take() else {
            // A reply where no call was made is the daemon's fault.
            self.lost(now);
            return None;
        };
        // The person whose session is asked for: a session's reply where
        // none is being started is the daemon's fault, as any other reply
        // to no call of its kind.
        let starting = if let Phase::Starting(person) = &self.phase {
            Some(person.clone())
        } else {
            None
        };
        match (asked, reply, starting) {
            (Asked::ListPeople, Reply::People(people), _) => {
                self.people = people::ordered(people);
                if self.people.is_empty() {
                    self.line = self.standing.map(warning);
                    self.enter(Phase::Naming);
                } else {
                    self.listed();
                }
                None
            }
            (Asked::Begin | Asked::Answer, Reply::Step(step), _) => self.stepped(step, now),
            (Asked::Begin | Asked::Answer, Reply::Refused(refusal), _) => {
                self.refused(asked, refusal, now)
            }
            (Asked::Cancel, Reply::Done | Reply::Refused(Refusal::NotAuthenticating), _) => {
                self.listed();
                None
            }
            (Asked::StartSession, Reply::Done, Some(person)) => {
                self.enter(Phase::Started(person));
                None
            }
            (Asked::StartSession, Reply::Refused(Refusal::SessionFailed), Some(person)) => {
                self.read_then_people(person, warning(text::SESSION_FAILED), now);
                None
            }
            _ => {
                self.lost(now);
                None
            }
        }
    }

    /// The person of the phase a step or a refusal answers: the one whose
    /// authentication was awaited, none where the person went back.
    fn awaited_person(&self) -> Option<Person> {
        match &self.phase {
            Phase::Beginning(person) | Phase::Judging(person) => Some(person.clone()),
            _ => None,
        }
    }

    /// A step of an authentication.
    fn stepped(&mut self, step: Step, now: Instant) -> Option<Request> {
        let Some(person) = self.awaited_person() else {
            // The person went back while it was awaited: the
            // authentication it left under way -- asking, or authenticated
            // -- is ended.
            self.enter(Phase::Cancelling);
            return Some(Request::Cancel);
        };
        if let Some(line) = said(&step.notes) {
            self.line = Some(line);
        }
        match step.prompt {
            Some(prompt) => {
                self.enter(Phase::Asking {
                    person,
                    prompt,
                    until: now + ANSWER_WITHIN,
                });
                None
            }
            None if step.notes.is_empty() => {
                self.enter(Phase::Starting(person));
                Some(Request::StartSession)
            }
            None => {
                let until = now + reading(self.line.as_ref());
                self.enter(Phase::Reading {
                    person,
                    until,
                    then: Then::Start,
                });
                None
            }
        }
    }

    /// A refusal of `Begin` or `Answer`.
    fn refused(&mut self, asked: Asked, refusal: Refusal, now: Instant) -> Option<Request> {
        let person = self.awaited_person();
        match (refusal, person) {
            (
                Refusal::AuthenticationFailed(_) | Refusal::LockedOut(_) | Refusal::Unavailable,
                None,
            ) => {
                // Gone back while it was awaited: nothing is under way.
                self.listed();
                None
            }
            (Refusal::NoSuchPerson, None) if asked == Asked::Begin => {
                self.listed();
                None
            }
            (Refusal::AuthenticationFailed(notes), Some(person)) => {
                self.failures += 1;
                if self.failures < ALLOWED_FAILURES {
                    self.line = Some(said(&notes).unwrap_or(warning(text::FAILED)));
                    return Some(self.begin(person));
                }
                let line = said(&notes).unwrap_or(warning(text::FAILED));
                self.read_then_people(person, line, now);
                None
            }
            (Refusal::LockedOut(seconds), Some(person)) => {
                self.line = Some(Line {
                    warning: true,
                    text: Shown::Waiting(seconds),
                });
                self.enter(Phase::Waiting {
                    person,
                    until: now + Duration::from_secs(seconds),
                });
                None
            }
            (Refusal::NoSuchPerson, Some(person)) if asked == Asked::Begin => {
                self.read_then_people(person, warning(text::FAILED), now);
                None
            }
            (Refusal::Unavailable, Some(person)) => {
                self.read_then_people(person, warning(text::AUTHENTICATION_ERROR), now);
                None
            }
            // What `Begin` or `Answer` is never answered with by a daemon
            // that took the greeter for the greeter.
            _ => {
                self.lost(now);
                None
            }
        }
    }

    /// `line` shown with `person` for as long as it takes to read, and then
    /// the list.
    fn read_then_people(&mut self, person: Person, line: Line, now: Instant) {
        let until = now + reading(Some(&line));
        self.line = Some(line);
        self.enter(Phase::Reading {
            person,
            until,
            then: Then::People,
        });
    }

    /// The screen at `now`.
    #[must_use]
    pub fn screen(&self, now: Instant) -> Screen {
        let mut screen = Screen {
            page: Page::Prompt,
            people_open: false,
            person: None,
            entry: None,
            line: self.line.clone(),
            busy: false,
            back: true,
        };
        let closed = |hint: Shown, secret: bool| {
            Some(Entry {
                hint,
                secret,
                open: false,
            })
        };
        let password = || Shown::Message(text::PASSWORD);
        match &self.phase {
            Phase::Listing => {
                screen.page = Page::Loading;
                screen.back = false;
            }
            Phase::People => {
                screen.page = Page::People;
                screen.people_open = true;
                screen.back = false;
            }
            Phase::Settling | Phase::Cancelling => {
                screen.page = Page::People;
                screen.back = false;
            }
            Phase::Naming => {
                screen.entry = Some(Entry {
                    hint: Shown::Message(text::USERNAME),
                    secret: false,
                    open: true,
                });
                screen.back = !self.people.is_empty();
            }
            Phase::Beginning(person) | Phase::Judging(person) => {
                screen.person = Some(person.clone());
                screen.entry = closed(password(), true);
                screen.busy = true;
            }
            Phase::Asking { person, prompt, .. } => {
                screen.person = Some(person.clone());
                screen.entry = Some(Entry {
                    hint: hint(&prompt.text),
                    secret: prompt.style == PromptStyle::Secret,
                    open: true,
                });
            }
            Phase::Reading {
                person,
                then: Then::People,
                ..
            } => {
                screen.person = Some(person.clone());
                screen.entry = closed(password(), true);
            }
            Phase::Reading {
                person,
                then: Then::Start,
                ..
            }
            | Phase::Starting(person)
            | Phase::Started(person) => {
                screen.person = Some(person.clone());
                screen.busy = true;
                screen.back = false;
            }
            Phase::Waiting { person, until } => {
                screen.person = Some(person.clone());
                screen.entry = closed(password(), true);
                screen.line = Some(Line {
                    warning: true,
                    text: Shown::Waiting(seconds_left(*until, now)),
                });
            }
            Phase::Unavailable { .. } | Phase::Gone => {
                screen.back = false;
            }
        }
        screen
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use proptest::prelude::*;

    use super::{
        ALLOWED_FAILURES, ANSWER_WITHIN, Conversation, Entry, Event, Finish, LONGEST_READING, Line,
        Page, Phase, Reaction, SHORTEST_READING, Screen, Shown, hint, reading, warning,
    };
    use crate::people::Person;
    use crate::reply::{Asked, Note, NoteKind, Prompt, PromptStyle, Refusal, Reply, Request, Step};
    use crate::text;

    fn person(account: &str, name: &str) -> Person {
        Person {
            account: account.to_owned(),
            name: name.to_owned(),
        }
    }

    fn people() -> Vec<Person> {
        vec![
            person("bob", "Bob Example"),
            person("alice", "Alice Example"),
        ]
    }

    fn password() -> Reply {
        asked(PromptStyle::Secret, "Password: ")
    }

    fn asked(style: PromptStyle, text: &str) -> Reply {
        Reply::Step(Step {
            notes: Vec::new(),
            prompt: Some(Prompt {
                style,
                text: text.to_owned(),
            }),
        })
    }

    fn authenticated(notes: Vec<Note>) -> Reply {
        Reply::Step(Step {
            notes,
            prompt: None,
        })
    }

    fn failed(notes: Vec<Note>) -> Reply {
        Reply::Refused(Refusal::AuthenticationFailed(notes))
    }

    fn note(kind: NoteKind, text: &str) -> Note {
        Note {
            kind,
            text: text.to_owned(),
        }
    }

    /// A login screen and its clock: `on` at the clock's time.
    struct Bed {
        screen: Conversation,
        now: Instant,
    }

    impl Bed {
        /// The list shown, the people listed.
        fn listed() -> Self {
            let mut bed = Self {
                screen: Conversation::new(),
                now: Instant::now(),
            };
            let started = bed.screen.start(bed.now);
            assert_eq!(started.request, Some(Request::ListPeople));
            assert_eq!(
                started.screen.map(|screen| screen.page),
                Some(Page::Loading)
            );
            bed.on(Event::Replied(Reply::People(people())));
            bed
        }

        fn on(&mut self, event: Event) -> Reaction {
            self.screen.on(event, self.now)
        }

        /// Alice chosen, and asked for her password.
        fn asking() -> Self {
            let mut bed = Self::listed();
            assert_eq!(
                bed.on(Event::Chose(0)).request,
                Some(Request::Begin("alice".to_owned()))
            );
            bed.on(Event::Replied(password()));
            bed
        }

        fn later(&mut self, by: Duration) {
            self.now += by;
        }

        fn shown(&self) -> Screen {
            self.screen.screen(self.now)
        }
    }

    /// Verifies: M22.17. Technique: partition -- the list first shown, a
    /// person's prompt, the list again after she went back, no one listed,
    /// and a login screen told nothing. Oracle: the coordinator's note of
    /// 2027-01-01 08:3x (the login screen after an automatic login that
    /// failed for good says so in one plain sentence). A login screen told
    /// the automatic login failed says it as the list's warning each time
    /// the list is shown, and on the page that names an account where no
    /// one is listed; a person's prompt keeps it until a line of its own
    /// takes its place, as every line is kept.
    #[test]
    fn a_login_screen_told_the_automatic_login_failed_says_so_on_its_list() {
        let told = Some(warning(text::AUTOMATIC_LOGIN_FAILED));
        let mut bed = Bed {
            screen: Conversation::new().telling(Some(text::AUTOMATIC_LOGIN_FAILED)),
            now: Instant::now(),
        };
        bed.screen.start(bed.now);
        let listed = bed
            .on(Event::Replied(Reply::People(people())))
            .screen
            .expect("shown");
        assert_eq!((listed.page, listed.line), (Page::People, told.clone()));
        bed.on(Event::Chose(0));
        bed.on(Event::Replied(password()));
        let asking = bed.shown();
        assert_eq!((asking.page, asking.line), (Page::Prompt, told.clone()));
        assert_eq!(bed.on(Event::Back).request, Some(Request::Cancel));
        bed.on(Event::Replied(Reply::Done));
        assert_eq!(bed.shown().line, told);

        let mut nobody = Conversation::new().telling(Some(text::AUTOMATIC_LOGIN_FAILED));
        let now = Instant::now();
        nobody.start(now);
        let naming = nobody
            .on(Event::Replied(Reply::People(Vec::new())), now)
            .screen
            .expect("shown");
        assert!(nobody.naming());
        assert_eq!(naming.line, told);

        assert_eq!(Bed::listed().shown().line, None);
    }

    /// Verifies: M22.17. Technique: partition -- the list shown, a person's
    /// prompt. Oracle: the coordinator's addendum of 2026-12-28 (the
    /// power items say on the screen when logind refuses them, as the
    /// message line). The refusal is the message line's warning on
    /// whatever page is shown, asks the daemon nothing and changes the
    /// page not at all.
    #[test]
    fn a_refused_power_act_is_said_on_the_message_line_of_any_page() {
        for mut bed in [Bed::listed(), Bed::asking()] {
            let before = bed.shown();
            let refused = bed.on(Event::PowerRefused(text::POWER_OFF_REFUSED));
            assert_eq!(refused.request, None);
            let shown = refused.screen.expect("shown");
            assert_eq!(
                shown.line,
                Some(Line {
                    warning: true,
                    text: Shown::Message(text::POWER_OFF_REFUSED),
                })
            );
            assert_eq!((shown.page, shown.person), (before.page, before.person));
        }
    }

    #[test]
    fn the_list_comes_first_in_its_order_and_a_person_chosen_is_asked_for_a_password() {
        let mut bed = Bed::listed();
        let shown = bed.shown();
        assert_eq!(shown.page, Page::People);
        assert!(shown.people_open && !shown.back);
        assert_eq!(bed.screen.people()[0].account, "alice");
        let chosen = bed.on(Event::Chose(0));
        assert_eq!(chosen.request, Some(Request::Begin("alice".to_owned())));
        let beginning = chosen.screen.expect("shown");
        assert!(beginning.busy);
        assert_eq!(beginning.person, Some(person("alice", "Alice Example")));
        assert_eq!(bed.screen.awaited(), Some(Asked::Begin));
        let prompted = bed.on(Event::Replied(password())).screen.expect("shown");
        assert_eq!(
            prompted.entry,
            Some(Entry {
                hint: Shown::Message(text::PASSWORD),
                secret: true,
                open: true
            })
        );
        assert!(prompted.back && !prompted.busy);
        assert_eq!(bed.screen.awaited(), None);
    }

    #[test]
    fn a_right_answer_starts_the_session_and_nothing_starts_twice() {
        let mut bed = Bed::asking();
        let answered = bed.on(Event::Answered);
        assert_eq!(answered.request, Some(Request::Answer));
        let judged = answered.screen.expect("shown");
        assert!(judged.busy);
        assert!(judged.entry.is_some_and(|entry| !entry.open));
        assert_eq!(
            bed.on(Event::Replied(authenticated(Vec::new()))).request,
            Some(Request::StartSession)
        );
        let starting = bed.shown();
        assert!(!starting.back && starting.entry.is_none());
        // Once authenticated there is no way back.
        assert_eq!(bed.on(Event::Back), Reaction::default());
        let started = bed.on(Event::Replied(Reply::Done));
        assert_eq!(started.request, None);
        assert_eq!(bed.screen.finished(), Some(Finish::Started));
        // The session's start is the end: a lost connection after it
        // changes nothing.
        assert_eq!(bed.on(Event::Lost), Reaction::default());
        assert_eq!(bed.screen.finished(), Some(Finish::Started));
    }

    #[test]
    fn what_the_modules_say_on_success_is_read_before_the_session_starts() {
        let mut bed = Bed::asking();
        bed.on(Event::Answered);
        let changed = note(
            NoteKind::Error,
            "This password is on the list: change it now.",
        );
        let read = bed.on(Event::Replied(authenticated(vec![changed])));
        assert_eq!(read.request, None);
        let shown = read.screen.expect("shown");
        assert_eq!(
            shown.line,
            Some(Line {
                warning: true,
                text: Shown::Said("This password is on the list: change it now.".to_owned())
            })
        );
        let until = bed.screen.deadline(bed.now).expect("a reading");
        assert!(until >= bed.now + SHORTEST_READING);
        bed.later(Duration::from_millis(500));
        assert_eq!(bed.on(Event::Elapsed).request, None, "still read");
        bed.now = until;
        assert_eq!(bed.on(Event::Elapsed).request, Some(Request::StartSession));
    }

    #[test]
    fn a_failure_says_why_and_begins_again_until_the_allowed_failures_are_spent() {
        let mut bed = Bed::asking();
        for round in 1..ALLOWED_FAILURES {
            bed.on(Event::Answered);
            let retried = bed.on(Event::Replied(failed(Vec::new())));
            assert_eq!(
                retried.request,
                Some(Request::Begin("alice".to_owned())),
                "{round}"
            );
            assert_eq!(
                retried.screen.expect("shown").line,
                Some(Line {
                    warning: true,
                    text: Shown::Message(text::FAILED)
                })
            );
            // The failure's line stays with the new prompt.
            let again = bed.on(Event::Replied(password())).screen.expect("shown");
            assert!(again.line.is_some());
        }
        bed.on(Event::Answered);
        let spent = bed.on(Event::Replied(failed(vec![note(
            NoteKind::Error,
            "Account expired",
        )])));
        assert_eq!(spent.request, None);
        let reading = spent.screen.expect("shown");
        assert_eq!(
            reading.line,
            Some(Line {
                warning: true,
                text: Shown::Said("Account expired".to_owned())
            })
        );
        bed.now = bed.screen.deadline(bed.now).expect("a reading");
        assert_eq!(
            bed.on(Event::Elapsed).screen.map(|screen| screen.page),
            Some(Page::People)
        );
        // The failures are counted afresh for the next person.
        bed.on(Event::Chose(1));
        bed.on(Event::Replied(password()));
        bed.on(Event::Answered);
        assert_eq!(
            bed.on(Event::Replied(failed(Vec::new()))).request,
            Some(Request::Begin("bob".to_owned()))
        );
    }

    #[test]
    fn a_wait_after_failures_is_counted_down_and_the_authentication_begins_again() {
        let mut bed = Bed::asking();
        bed.on(Event::Answered);
        let waits = bed.on(Event::Replied(Reply::Refused(Refusal::LockedOut(2))));
        assert_eq!(waits.request, None);
        let shown = waits.screen.expect("shown");
        assert_eq!(shown.line.map(|line| line.text), Some(Shown::Waiting(2)));
        assert!(shown.entry.is_some_and(|entry| !entry.open));
        // A part of a second is counted whole, and each whole second is a
        // change of the screen.
        bed.later(Duration::from_millis(300));
        assert_eq!(
            bed.screen.deadline(bed.now),
            Some(bed.now + Duration::from_millis(700))
        );
        assert_eq!(
            bed.on(Event::Elapsed)
                .screen
                .and_then(|screen| screen.line)
                .map(|line| line.text),
            Some(Shown::Waiting(2))
        );
        bed.later(Duration::from_millis(700));
        assert_eq!(
            bed.screen.deadline(bed.now),
            Some(bed.now + Duration::from_secs(1))
        );
        assert_eq!(
            bed.on(Event::Elapsed)
                .screen
                .and_then(|screen| screen.line)
                .map(|line| line.text),
            Some(Shown::Waiting(1))
        );
        bed.later(Duration::from_secs(1));
        assert_eq!(bed.screen.deadline(bed.now), Some(bed.now));
        let again = bed.on(Event::Elapsed);
        assert_eq!(again.request, Some(Request::Begin("alice".to_owned())));
        assert_eq!(again.screen.expect("shown").line, None);
    }

    #[test]
    fn a_wait_on_beginning_and_going_back_from_it() {
        let mut bed = Bed::listed();
        bed.on(Event::Chose(0));
        bed.on(Event::Replied(Reply::Refused(Refusal::LockedOut(60))));
        assert_eq!(
            bed.shown().line.map(|line| line.text),
            Some(Shown::Waiting(60))
        );
        let back = bed.on(Event::Back);
        assert_eq!(back.request, None);
        assert_eq!(back.screen.map(|screen| screen.page), Some(Page::People));
        assert_eq!(bed.screen.deadline(bed.now), None);
    }

    #[test]
    fn going_back_from_a_prompt_cancels_the_authentication() {
        let mut bed = Bed::asking();
        let back = bed.on(Event::Back);
        assert_eq!(back.request, Some(Request::Cancel));
        let shown = back.screen.expect("shown");
        assert_eq!(shown.page, Page::People);
        assert!(!shown.people_open, "the list waits for the cancel's reply");
        assert_eq!(bed.on(Event::Chose(0)).request, None);
        let listed = bed.on(Event::Replied(Reply::Done));
        assert!(listed.screen.expect("shown").people_open);
        // A cancel the daemon found nothing to end for ends the same way.
        let mut bed = Bed::asking();
        bed.on(Event::Back);
        bed.on(Event::Replied(Reply::Refused(Refusal::NotAuthenticating)));
        assert_eq!(bed.shown().page, Page::People);
    }

    #[test]
    fn going_back_while_the_daemon_judges_waits_for_its_reply_and_ends_what_it_left() {
        // An answer judged, then a prompt again: cancelled.
        let mut bed = Bed::asking();
        bed.on(Event::Answered);
        assert_eq!(bed.on(Event::Back).request, None);
        assert_eq!(
            bed.on(Event::Replied(password())).request,
            Some(Request::Cancel)
        );
        bed.on(Event::Replied(Reply::Done));
        assert!(bed.shown().people_open);
        // Authenticated after all: cancelled, never a session.
        let mut bed = Bed::asking();
        bed.on(Event::Answered);
        bed.on(Event::Back);
        assert_eq!(
            bed.on(Event::Replied(authenticated(Vec::new()))).request,
            Some(Request::Cancel)
        );
        // Refused, or waiting, or the daemon unavailable: nothing is under
        // way, and the list is shown at once.
        for refusal in [
            failed(Vec::new()),
            Reply::Refused(Refusal::LockedOut(30)),
            Reply::Refused(Refusal::Unavailable),
        ] {
            let mut bed = Bed::asking();
            bed.on(Event::Answered);
            bed.on(Event::Back);
            assert_eq!(bed.on(Event::Replied(refusal)).request, None);
            assert!(bed.shown().people_open);
        }
        // An account that is nobody's, gone back from as it began.
        let mut bed = Bed::listed();
        bed.on(Event::Chose(0));
        bed.on(Event::Back);
        bed.on(Event::Replied(Reply::Refused(Refusal::NoSuchPerson)));
        assert!(bed.shown().people_open);
    }

    #[test]
    fn not_listed_asks_for_an_account_and_begins_for_it() {
        let mut bed = Bed::listed();
        let naming = bed.on(Event::NotListed).screen.expect("shown");
        assert!(bed.screen.naming());
        assert_eq!(
            naming.entry,
            Some(Entry {
                hint: Shown::Message(text::USERNAME),
                secret: false,
                open: true
            })
        );
        assert!(naming.back && naming.person.is_none());
        // Nothing typed, or only spaces, or longer than an account is,
        // begins nothing.
        assert_eq!(bed.on(Event::Named("  ".to_owned())), Reaction::default());
        assert_eq!(bed.on(Event::Named("x".repeat(257))), Reaction::default());
        assert_eq!(
            bed.on(Event::Named(" carol ".to_owned())).request,
            Some(Request::Begin("carol".to_owned()))
        );
        // An account that is nobody's fails as a wrong password does, and
        // the list follows.
        bed.on(Event::Replied(Reply::Refused(Refusal::NoSuchPerson)));
        assert_eq!(
            bed.shown().line.map(|line| line.text),
            Some(Shown::Message(text::FAILED))
        );
        bed.now = bed.screen.deadline(bed.now).expect("a reading");
        bed.on(Event::Elapsed);
        assert_eq!(bed.shown().page, Page::People);
        // Back from the name goes to the list.
        bed.on(Event::NotListed);
        assert_eq!(
            bed.on(Event::Back).screen.map(|screen| screen.page),
            Some(Page::People)
        );
    }

    #[test]
    fn with_nobody_to_list_the_name_is_asked_and_there_is_no_way_back() {
        let mut screen = Conversation::default();
        let now = Instant::now();
        screen.start(now);
        let naming = screen
            .on(Event::Replied(Reply::People(Vec::new())), now)
            .screen
            .expect("shown");
        assert_eq!(naming.page, Page::Prompt);
        assert!(!naming.back);
        assert_eq!(screen.on(Event::Back, now), Reaction::default());
    }

    #[test]
    fn a_visible_prompt_and_pam_s_own_words_are_shown_as_pam_says_them() {
        let mut bed = Bed::listed();
        bed.on(Event::Chose(0));
        let shown = bed
            .on(Event::Replied(Reply::Step(Step {
                notes: vec![
                    note(NoteKind::Information, "Welcome"),
                    note(NoteKind::Information, "Touch the key"),
                ],
                prompt: Some(Prompt {
                    style: PromptStyle::Visible,
                    text: "One-time code: ".to_owned(),
                }),
            })))
            .screen
            .expect("shown");
        assert_eq!(
            shown.entry,
            Some(Entry {
                hint: Shown::Said("One-time code".to_owned()),
                secret: false,
                open: true
            })
        );
        assert_eq!(
            shown.line,
            Some(Line {
                warning: false,
                text: Shown::Said("Welcome\nTouch the key".to_owned())
            })
        );
        // The answer clears the line; the next prompt is a password.
        assert_eq!(bed.on(Event::Answered).screen.expect("shown").line, None);
        bed.on(Event::Replied(password()));
        assert!(bed.shown().entry.is_some_and(|entry| entry.secret));
    }

    /// Partitions of PAM's prompt: its own "Password:", a word with a
    /// colon, a full-width colon, spaces, no colon.
    #[test]
    fn the_hint_is_pam_s_prompt_without_its_colon() {
        assert_eq!(hint("Password:"), Shown::Message(text::PASSWORD));
        assert_eq!(hint("Password: "), Shown::Message(text::PASSWORD));
        assert_eq!(hint("Passwort: "), Shown::Said("Passwort".to_owned()));
        assert_eq!(hint(" PIN :  "), Shown::Said("PIN".to_owned()));
        assert_eq!(
            hint("\u{5bc6}\u{7801}\u{ff1a}"),
            Shown::Said("\u{5bc6}\u{7801}".to_owned())
        );
        assert_eq!(hint("Token"), Shown::Said("Token".to_owned()));
    }

    #[test]
    fn a_failed_session_s_start_is_said_and_the_list_follows() {
        let mut bed = Bed::asking();
        bed.on(Event::Answered);
        bed.on(Event::Replied(authenticated(Vec::new())));
        let said = bed.on(Event::Replied(Reply::Refused(Refusal::SessionFailed)));
        assert_eq!(
            said.screen.expect("shown").line.map(|line| line.text),
            Some(Shown::Message(text::SESSION_FAILED))
        );
        bed.now = bed.screen.deadline(bed.now).expect("a reading");
        bed.on(Event::Elapsed);
        assert!(bed.shown().people_open);
    }

    #[test]
    fn a_daemon_that_failed_closed_is_said_and_the_list_follows() {
        let mut bed = Bed::asking();
        bed.on(Event::Answered);
        bed.on(Event::Replied(Reply::Refused(Refusal::Unavailable)));
        assert_eq!(
            bed.shown().line.map(|line| line.text),
            Some(Shown::Message(text::AUTHENTICATION_ERROR))
        );
        // Back during the message goes to the list at once.
        assert_eq!(
            bed.on(Event::Back).screen.map(|screen| screen.page),
            Some(Page::People)
        );
    }

    /// What a case does to a bed before its reply.
    type Made = fn(&mut Bed);

    /// Breakers of the protocol: what a call is never answered with, a
    /// reply nothing awaited, the connection lost.
    #[test]
    fn a_reply_out_of_sequence_ends_the_greeter_once_its_message_is_read() {
        let cases: Vec<(Made, Reply)> = vec![
            (|_| {}, Reply::Done),
            (
                |bed| {
                    bed.on(Event::Answered);
                },
                Reply::People(Vec::new()),
            ),
            (
                |bed| {
                    bed.on(Event::Answered);
                },
                Reply::Refused(Refusal::NotAuthenticating),
            ),
            (
                |bed| {
                    bed.on(Event::Answered);
                },
                Reply::Refused(Refusal::NoSuchPerson),
            ),
            (
                |bed| {
                    bed.on(Event::Answered);
                },
                Reply::Refused(Refusal::NotPermitted),
            ),
            (
                |bed| {
                    bed.on(Event::Back);
                },
                Reply::Refused(Refusal::SessionFailed),
            ),
        ];
        for (made, reply) in cases {
            let mut bed = Bed::asking();
            made(&mut bed);
            let ended = bed.on(Event::Replied(reply.clone()));
            assert_eq!(ended.request, None, "{reply:?}");
            let shown = ended.screen.expect("shown");
            assert_eq!(
                shown.line.map(|line| line.text),
                Some(Shown::Message(text::AUTHENTICATION_ERROR)),
                "{reply:?}"
            );
            assert!(shown.entry.is_none() && !shown.back);
            assert_eq!(bed.screen.finished(), None);
            bed.now = bed.screen.deadline(bed.now).expect("a reading");
            bed.on(Event::Elapsed);
            assert_eq!(bed.screen.finished(), Some(Finish::Unavailable));
            // Nothing after the end is taken.
            assert_eq!(bed.on(Event::Replied(password())).request, None);
            assert_eq!(bed.on(Event::Lost), Reaction::default());
        }
        // The people refused: the greeter is not the greeter to the daemon.
        let mut screen = Conversation::new();
        let now = Instant::now();
        screen.start(now);
        screen.on(Event::Replied(Reply::Refused(Refusal::NotPermitted)), now);
        assert_eq!(screen.awaited(), None);
        assert!(screen.screen(now).line.is_some());
        // A session asked for and answered with what it is never answered
        // with.
        let mut bed = Bed::asking();
        bed.on(Event::Answered);
        bed.on(Event::Replied(authenticated(Vec::new())));
        bed.on(Event::Replied(Reply::Refused(Refusal::NotAuthenticated)));
        assert!(matches!(bed.screen.phase, Phase::Unavailable { .. }));
    }

    /// Boundary of the prompt's wait: just before it, nothing; at it, the
    /// attempt is cancelled, before the daemon gives up on the answer and
    /// on the connection.
    #[test]
    fn a_prompt_left_unanswered_is_cancelled() {
        let mut bed = Bed::asking();
        assert_eq!(bed.screen.deadline(bed.now), Some(bed.now + ANSWER_WITHIN));
        bed.later(ANSWER_WITHIN.saturating_sub(Duration::from_millis(1)));
        assert_eq!(bed.on(Event::Elapsed), Reaction::default());
        bed.later(Duration::from_millis(1));
        let cancelled = bed.on(Event::Elapsed);
        assert_eq!(cancelled.request, Some(Request::Cancel));
        assert_eq!(
            cancelled.screen.map(|screen| screen.page),
            Some(Page::People)
        );
        bed.on(Event::Replied(Reply::Done));
        assert!(bed.shown().people_open);
    }

    /// Boundary of the reading time: a long note is read for
    /// `LONGEST_READING` at most, so that the session it precedes is asked
    /// for while the daemon still waits.
    #[test]
    fn a_long_note_is_read_for_the_longest_reading_at_most() {
        let mut bed = Bed::asking();
        bed.on(Event::Answered);
        bed.on(Event::Replied(authenticated(vec![note(
            NoteKind::Information,
            &"n".repeat(4096),
        )])));
        assert_eq!(
            bed.screen.deadline(bed.now),
            Some(bed.now + LONGEST_READING)
        );
    }

    #[test]
    fn a_line_without_words_is_read_for_the_shortest_reading() {
        // Technique: boundary values of the reading time. Oracle: a line
        // with no words to read -- none, or the wait's countdown, which
        // is no line read before going on -- takes the floor.
        assert_eq!(reading(None), SHORTEST_READING);
        let waiting = Line {
            warning: false,
            text: Shown::Waiting(30),
        };
        assert_eq!(reading(Some(&waiting)), SHORTEST_READING);
    }

    #[test]
    fn the_connection_lost_at_a_prompt_empties_and_closes_it() {
        let mut bed = Bed::asking();
        assert!(!bed.screen.unavailable());
        let lost = bed.on(Event::Lost).screen.expect("shown");
        assert!(bed.screen.unavailable());
        assert!(lost.entry.is_none());
        assert_eq!(bed.screen.awaited(), None);
        assert_eq!(bed.on(Event::Answered), Reaction::default());
        assert_eq!(bed.on(Event::Back), Reaction::default());
        // Time before its message is read changes nothing.
        assert_eq!(bed.on(Event::Elapsed), Reaction::default());
    }

    #[test]
    fn acts_that_do_not_fit_the_screen_change_nothing() {
        let mut bed = Bed::listed();
        assert_eq!(bed.on(Event::Answered), Reaction::default());
        assert_eq!(bed.on(Event::Named("x".to_owned())), Reaction::default());
        assert_eq!(bed.on(Event::Chose(9)), Reaction::default());
        assert_eq!(bed.on(Event::Back), Reaction::default());
        assert_eq!(bed.on(Event::Elapsed), Reaction::default());
        bed.on(Event::Chose(0));
        assert_eq!(bed.on(Event::NotListed), Reaction::default());
    }

    /// What a step at random is, for the property below.
    fn any_reply_to(asked: Asked, pick: u8, notes: bool) -> Reply {
        let notes = if notes {
            vec![note(NoteKind::Error, "said")]
        } else {
            Vec::new()
        };
        match (asked, pick % 9) {
            (Asked::ListPeople, 0) => Reply::People(Vec::new()),
            (Asked::ListPeople, _) => Reply::People(people()),
            (Asked::Begin | Asked::Answer, 0 | 1) => password(),
            (Asked::Begin | Asked::Answer, 2) => asked_visible(),
            (Asked::Begin | Asked::Answer, 3) => authenticated(notes),
            (Asked::Begin | Asked::Answer, 4) => failed(notes),
            (Asked::Begin | Asked::Answer, 5) => {
                Reply::Refused(Refusal::LockedOut(u64::from(pick % 4)))
            }
            (Asked::Begin | Asked::Answer, 6) => Reply::Refused(Refusal::Unavailable),
            (Asked::Begin | Asked::Answer, 7) => Reply::Refused(Refusal::NoSuchPerson),
            (Asked::Cancel | Asked::StartSession, 0) => Reply::Refused(Refusal::SessionFailed),
            (_, 8) => Reply::Refused(Refusal::NotAuthenticating),
            _ => Reply::Done,
        }
    }

    fn asked_visible() -> Reply {
        asked(PromptStyle::Visible, "Code:")
    }

    /// One step of a random run: an act of the person's, time, the daemon's
    /// reply to what is awaited, or the connection lost.
    #[derive(Debug, Clone)]
    enum Act {
        Typed,
        Person(u8),
        Reply(u8, bool),
        Later(u16),
        Lost,
    }

    fn act() -> impl Strategy<Value = Act> {
        prop_oneof![
            3 => Just(Act::Typed),
            6 => any::<u8>().prop_map(Act::Person),
            6 => (any::<u8>(), any::<bool>()).prop_map(|(pick, notes)| Act::Reply(pick, notes)),
            2 => (0..5000_u16).prop_map(Act::Later),
            1 => Just(Act::Lost),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// State transition, over random runs of the person's acts and the
        /// daemon's replies. Oracles: the row's "the password field cleared
        /// on every state change" -- every change of the phase gives a
        /// screen, which the program shows with its entry emptied, so what
        /// was typed never outlives the state it was typed in; one call at
        /// a time; an answer sent only from an open prompt; and a session
        /// asked for only after the daemon's step without a prompt, never
        /// after a failure.
        #[test]
        fn every_change_empties_the_entry_and_no_session_starts_unauthenticated(
            acts in proptest::collection::vec(act(), 0..80),
        ) {
            let mut bed = Bed {
                screen: Conversation::new(),
                now: Instant::now(),
            };
            let mut typed = false;
            let mut last_step_authenticated = false;
            let mut reaction = bed.screen.start(bed.now);
            for act in acts {
                if reaction.screen.is_some() {
                    // The program shows the screen: the entry emptied.
                    typed = false;
                }
                let before = bed.screen.phase.clone();
                let awaited = bed.screen.awaited();
                let event = match act {
                    Act::Typed => {
                        if bed.screen.screen(bed.now).entry.is_some_and(|entry| entry.open) {
                            typed = true;
                        }
                        continue;
                    }
                    Act::Person(pick) => match pick % 6 {
                        0 => Event::Chose(usize::from(pick / 6 % 3)),
                        1 => Event::NotListed,
                        2 => Event::Named(if pick % 2 == 0 { "carol".to_owned() } else { String::new() }),
                        3 | 4 => Event::Answered,
                        _ => Event::Back,
                    },
                    Act::Reply(pick, notes) => match awaited {
                        Some(asked) => {
                            let reply = any_reply_to(asked, pick, notes);
                            if matches!(asked, Asked::Begin | Asked::Answer) {
                                last_step_authenticated = matches!(&reply, Reply::Step(Step { prompt: None, .. }));
                            }
                            Event::Replied(reply)
                        }
                        None => Event::Replied(Reply::Done),
                    },
                    Act::Later(milliseconds) => {
                        bed.later(Duration::from_millis(u64::from(milliseconds)));
                        Event::Elapsed
                    }
                    Act::Lost => Event::Lost,
                };
                let answer_allowed = matches!(before, Phase::Asking { .. }) && matches!(event, Event::Answered);
                let replied = matches!(event, Event::Replied(_));
                reaction = bed.on(event);
                if bed.screen.phase != before {
                    prop_assert!(reaction.screen.is_some(), "{before:?} -> {:?} showed nothing", bed.screen.phase);
                }
                if let Some(request) = &reaction.request {
                    // A call follows only a reply to the one before, or no
                    // call awaited at all.
                    prop_assert!(
                        awaited.is_none() || replied,
                        "{request:?} sent while {awaited:?} was awaited"
                    );
                    if *request == Request::Answer {
                        prop_assert!(answer_allowed, "an answer sent from {before:?}");
                    }
                    if *request == Request::StartSession {
                        prop_assert!(last_step_authenticated, "a session asked for unauthenticated");
                    }
                }
            }
            // Whatever was typed lasts no longer than the state it was
            // typed in.
            if reaction.screen.is_some() {
                typed = false;
            }
            let open = bed.screen.screen(bed.now).entry.is_some_and(|entry| entry.open);
            prop_assert!(!typed || open);
        }
    }
}
