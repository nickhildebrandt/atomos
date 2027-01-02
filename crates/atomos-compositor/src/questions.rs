// SPDX-License-Identifier: GPL-3.0-or-later

//! The compositor's half of what it says with the login daemon as its
//! session's leader (roadmap M22.227; the daemon's half is roadmap
//! M6.31): the protected dialog's connections, each made by the daemon for
//! one live question, and the facts of the session only the compositor
//! knows.
//!
//! **Why the daemon makes the connection.** The protected dialog is a
//! system unit under an account of its own, not a program the compositor
//! starts (roadmap M22.227), so the compositor cannot hand it a
//! socket pair as it hands the shell's components theirs (the rulebook's
//! R22.34). No socket the person can reach may carry it either: a relay put
//! in its place was caught in the study's prototype only by the dialog's
//! own check, and a listening socket would tell the dialog who listened,
//! not who accepts (the study's attacker review, F4). So the login daemon,
//! which the dialog and the compositor each reach as a peer the kernel
//! names, makes one socket pair per live question, hands one end to the
//! dialog's process, and sends the other here with the question's cookie.
//! That end is served in the Prompt role ([`ShellRole::Prompt`]) while the
//! cookie is live, and ended when it ends: a connection nobody else can
//! obtain, R22.34's point, from a third origin.
//!
//! **The interface**, Varlink (decision 0136), `io.atomos.Login.Leader`, on
//! one connection the compositor keeps to the daemon:
//!
//! - `Attend() -> (opened: ?Opened, ended: ?Ended)`, called once with
//!   `more`: every reply continues, and carries one of the two.
//!   - `Opened (cookie: string, session: string, kind: (prompt))`, with
//!     exactly one descriptor beside it: the compositor's end of the
//!     question's connection. It is received close-on-exec
//!     (`MSG_CMSG_CLOEXEC`, `atomos-syscall`), and served only where the
//!     session is this one's, the kind is one it serves, and the cookie was
//!     neither served nor ended before; refused otherwise, and the refusal
//!     told (`Refused`). `kind` names the kind of connection,
//!     so that the per-grant capture connection and the login passage's
//!     baton (decision 0294 point 4) are one message family, not three;
//!     `prompt` is the one served today.
//!   - `Ended (cookie: string)`: the question is over -- answered, refused,
//!     withdrawn by its asker or timed out; its connection is ended, and a
//!     connection for it that comes after is refused.
//! - `Cancelled (cookie: string, reason: (locked, switched))`, `oneway`:
//!   the compositor ended the question's connection, as the session locked
//!   or left the front of its seat, or announced it would (roadmap
//!   M22.227; decision 0293 rules 2 to 4: a background session shows no
//!   prompt).
//! - `Refused (cookie: string)`, `oneway`: a connection for the cookie was
//!   refused as it came, and closed; one served for it before stays.
//! - `Presence (locked: bool, front: bool, focused: bool)`, `oneway`: what
//!   the askers' presence function reads of the session
//!   (permissionseverywhere section 6, clauses 2 and 3): locked or not, in
//!   front of its seat or not, and, where `focused`, the pidfd of the
//!   process of the application whose window has the focus beside it --
//!   read from its connection's socket (`SO_PEERPIDFD`), never a unit name
//!   or anything else the person's programs could set (the attacker review,
//!   F1). Told whenever one of them changes.
//!
//! Every message is bounded ([`LIMIT`]); a cookie and a session are short
//! words ([`is_word`]). Whatever the daemon says that this does not read --
//! a reply of another form, an error, a reply that does not continue, a
//! descriptor where none belongs or none where one does -- ends the
//! connection: no question can be live without the daemon, so every
//! prompt is ended with it.

use std::collections::VecDeque;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixStream;

use atomos_json::{Map, Value};
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{Call, Message, Reply};
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_server::ClientId;

/// The interface, by its name.
pub const INTERFACE: &str = "io.atomos.Login.Leader";

/// The longest message read or written, in bytes: an event is two short
/// words and a kind.
pub const LIMIT: usize = 4096;

/// The longest cookie or session name, in bytes.
pub const WORD_MOST: usize = 64;

/// The most bytes queued for the daemon that it has not read: a daemon
/// that falls this far behind is given up, so that what waits for it --
/// each focus told holding a pidfd -- stays bounded (R22.33).
pub const QUEUED_MOST: usize = 16 * LIMIT;

/// How many ended cookies are remembered, so that a connection for one of
/// them that comes late is refused: the daemon makes no cookie twice, so
/// the bound only keeps the memory finite.
pub const ENDED_KEPT: usize = 256;

/// Whether `text` is a cookie or a session's name as the interface allows
/// one: 1 to [`WORD_MOST`] letters, digits, `-` and `_` of ASCII.
#[must_use]
pub fn is_word(text: &str) -> bool {
    (1..=WORD_MOST).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// A question's cookie, as the daemon named it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cookie(String);

impl Cookie {
    /// The cookie as the wire names it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Cookie {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The kinds of connection the daemon makes, by their words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The protected dialog's (roadmap M22.227): served in the Prompt role.
    Prompt,
}

impl Kind {
    /// The role a connection of this kind is served in.
    #[must_use]
    pub const fn role(self) -> ShellRole {
        match self {
            Self::Prompt => ShellRole::Prompt,
        }
    }

    fn of_word(word: &str) -> Option<Self> {
        (word == "prompt").then_some(Self::Prompt)
    }
}

/// One event the daemon said.
#[derive(Debug)]
pub enum Event {
    /// A question's connection: one end, its cookie, the session it is for
    /// and its kind.
    Opened {
        /// The question's cookie.
        cookie: Cookie,
        /// The session the question is for, by logind's name of it.
        session: String,
        /// The kind of connection; `None` for a word not known here.
        kind: Option<Kind>,
        /// The compositor's end.
        end: OwnedFd,
    },
    /// A question is over.
    Ended(Cookie),
    /// A question's connection whose end the kernel cut, as the compositor
    /// could open no more descriptors: that question alone is refused, and
    /// the daemon heard on (`Descriptors::Marked`).
    Unreceived(Cookie),
}

atomos_error::error! {
    /// Why the daemon's word could not be read: each ends the connection.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// A call, where only replies come.
        #[error("the login daemon sent a call")]
        Call,
        /// An error, where only events come.
        #[error("the login daemon answered with the error {0}")]
        Failed(String),
        /// A reply that does not continue: the daemon stopped attending.
        #[error("the login daemon stopped telling the session's questions")]
        Stopped,
        /// Neither an opened nor an ended question, or both, or more.
        #[error("the login daemon's event is neither one question opened nor one ended")]
        Shape,
        /// A field missing, of another type, or a cookie or session that is no
        /// word.
        #[error("the login daemon's event has no valid {0}")]
        Field(&'static str),
        /// Descriptors not one beside an opened question, or any beside an
        /// ended one.
        #[error("the login daemon sent {0} descriptors where its event takes {1}")]
        Descriptors(usize, usize),
        /// Descriptors the kernel cut beside an event that takes none.
        #[error("the login daemon sent descriptors, cut, where its event takes none")]
        Cut,
    }
}

/// The word of `object` at `field`, where it is one ([`is_word`]).
fn word<'a>(object: &'a Map<String, Value>, field: &'static str) -> Result<&'a str, Malformed> {
    object
        .get(field)
        .and_then(Value::as_str)
        .filter(|text| is_word(text))
        .ok_or(Malformed::Field(field))
}

/// The event `message` says, with its `descriptors`, of which the kernel
/// cut some where `cut`: an opened question whose end was cut is
/// [`Event::Unreceived`], whatever of its descriptors came closed.
///
/// # Errors
///
/// [`Malformed`]: anything but a continuing reply that carries exactly one
/// question opened, with exactly one descriptor or its end cut, or one
/// ended, with none.
pub fn read_event(
    message: Message,
    mut descriptors: Vec<OwnedFd>,
    cut: bool,
) -> Result<Event, Malformed> {
    let reply: Reply = match message {
        Message::Call(_) => return Err(Malformed::Call),
        Message::Reply(reply) => reply,
    };
    if let Some(error) = reply.error {
        return Err(Malformed::Failed(error));
    }
    if !reply.continues {
        return Err(Malformed::Stopped);
    }
    let mut fields = reply.parameters.into_iter();
    let (Some((name, Value::Object(object))), None) = (fields.next(), fields.next()) else {
        return Err(Malformed::Shape);
    };
    let held = |taken: usize, descriptors: &Vec<OwnedFd>| {
        if descriptors.len() == taken {
            Ok(())
        } else {
            Err(Malformed::Descriptors(descriptors.len(), taken))
        }
    };
    match name.as_str() {
        "opened" => {
            let cookie = Cookie(word(&object, "cookie")?.to_owned());
            let session = word(&object, "session")?.to_owned();
            let kind = object
                .get("kind")
                .and_then(Value::as_str)
                .ok_or(Malformed::Field("kind"))?;
            if cut {
                return Ok(Event::Unreceived(cookie));
            }
            held(1, &descriptors)?;
            let end = descriptors.pop().ok_or(Malformed::Descriptors(0, 1))?;
            Ok(Event::Opened {
                cookie,
                session,
                kind: Kind::of_word(kind),
                end,
            })
        }
        "ended" => {
            if cut {
                return Err(Malformed::Cut);
            }
            held(0, &descriptors)?;
            Ok(Event::Ended(Cookie(word(&object, "cookie")?.to_owned())))
        }
        _ => Err(Malformed::Shape),
    }
}

/// Why the compositor ended a question's connection, as it tells the
/// daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cancel {
    /// The session locked.
    Locked,
    /// The session left the front of its seat, or announced it would.
    Switched,
}

impl Cancel {
    /// The reason's word on the wire.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Locked => "locked",
            Self::Switched => "switched",
        }
    }
}

atomos_error::error! {
    /// Why a question's connection is refused.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Refusal {
        /// For another session than this one.
        #[error("it is for another session")]
        OtherSession,
        /// The session is not in front of its seat, or is leaving it: a
        /// background session shows no question (decision 0293 rules 2 to 4).
        #[error("the session is not in front of its seat")]
        Away,
        /// Of a kind the compositor does not serve.
        #[error("its kind is not one the compositor serves")]
        Kind,
        /// Its cookie's connection is served already: one connection a cookie.
        #[error("its cookie has a connection already")]
        Twice,
        /// Its cookie ended before it came.
        #[error("its cookie has ended")]
        Ended,
    }
}

/// What the compositor knows of the session that the askers' presence
/// function reads (`Presence`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presence {
    /// Whether the session is locked.
    pub locked: bool,
    /// Whether it is in front of its seat.
    pub front: bool,
    /// The client whose window has the focus, where one has.
    pub focused: Option<ClientId>,
}

/// The questions of one session, as the compositor serves them: each live
/// cookie and the client its connection is served as, and the cookies
/// ended lately. What it decides, the session does ([`Questions`]).
#[derive(Debug, Default)]
pub struct Book {
    live: Vec<(Cookie, ClientId)>,
    ended: VecDeque<Cookie>,
}

impl Book {
    /// Whether a connection for `cookie`, for `session`, of `kind`, may be
    /// served in a session named `own`, in front of its seat where `front`.
    ///
    /// # Errors
    ///
    /// The [`Refusal`] that holds, judged in this order: the session, its
    /// being in front, the kind, the cookie served already, the cookie
    /// ended.
    pub fn admits(
        &self,
        own: &str,
        front: bool,
        cookie: &Cookie,
        session: &str,
        kind: Option<Kind>,
    ) -> Result<Kind, Refusal> {
        if session != own {
            return Err(Refusal::OtherSession);
        }
        if !front {
            return Err(Refusal::Away);
        }
        let kind = kind.ok_or(Refusal::Kind)?;
        if self.live.iter().any(|(live, _)| live == cookie) {
            return Err(Refusal::Twice);
        }
        if self.ended.contains(cookie) {
            return Err(Refusal::Ended);
        }
        Ok(kind)
    }

    /// `cookie`'s connection is served as `client`.
    pub fn serve(&mut self, cookie: Cookie, client: ClientId) {
        self.live.push((cookie, client));
    }

    /// `cookie` ended: the client its connection was served as, where it
    /// was live.
    pub fn end(&mut self, cookie: &Cookie) -> Option<ClientId> {
        let at = self.live.iter().position(|(live, _)| live == cookie);
        let client = at.map(|at| self.live.remove(at).1);
        self.remember(cookie.clone());
        client
    }

    /// Every live cookie ended at once, with the client of each.
    pub fn end_all(&mut self) -> Vec<(Cookie, ClientId)> {
        let ended = std::mem::take(&mut self.live);
        for (cookie, _) in &ended {
            self.remember(cookie.clone());
        }
        ended
    }

    /// Forgets the live cookies whose clients `gone` says left by
    /// themselves: their questions end at the daemon, which hears it from
    /// the dialog.
    pub fn forget_gone(&mut self, gone: impl Fn(&ClientId) -> bool) {
        let left: Vec<Cookie> = self
            .live
            .iter()
            .filter(|(_, client)| gone(client))
            .map(|(cookie, _)| cookie.clone())
            .collect();
        for cookie in left {
            let _ = self.end(&cookie);
        }
    }

    fn remember(&mut self, cookie: Cookie) {
        if self.ended.contains(&cookie) {
            return;
        }
        if self.ended.len() == ENDED_KEPT {
            self.ended.pop_front();
        }
        self.ended.push_back(cookie);
    }
}

atomos_error::error! {
    /// Why the connection to the daemon ended.
    #[derive(Debug)]
    pub enum Error {
        /// Its connection failed, or the daemon ended it.
        #[error("the connection to the login daemon failed")]
        Connection(#[from] atomos_varlink::connection::Error),
        /// The daemon said something this does not read.
        #[error("the login daemon's word could not be read")]
        Malformed(#[from] Malformed),
        /// The daemon reads too little of what it is told.
        #[error("the login daemon left {0} bytes unread, more than {QUEUED_MOST}")]
        Behind(usize),
    }
}

/// The connection to the daemon, attending to the session's questions, and
/// the book of them.
#[derive(Debug)]
pub struct Questions {
    connection: Connection,
    /// The session, by logind's name of it: a question for another is
    /// refused.
    session: String,
    book: Book,
    /// The presence last told, as it was told: its focused client none
    /// where its pidfd could not be read.
    told: Option<Presence>,
}

impl Questions {
    /// Attends to the questions of the session `session` on `stream`, the
    /// compositor's connection to the daemon: `Attend` is asked, to be
    /// sent with the next [`Questions::flush`].
    #[must_use]
    pub fn attend(stream: UnixStream, session: &str) -> Self {
        // A question's end the kernel cut costs that question alone.
        let mut connection = Connection::new(stream, LIMIT, Descriptors::Marked);
        let mut call = Call::new(&format!("{INTERFACE}.Attend"), Map::new());
        call.more = true;
        connection.send(&call.json(), Vec::new());
        Self {
            connection,
            session: session.to_owned(),
            book: Book::default(),
            told: None,
        }
    }

    /// A duplicate of the connection's socket, for a loop to watch.
    ///
    /// # Errors
    ///
    /// When it cannot be duplicated.
    pub fn descriptor(&self) -> Result<OwnedFd, std::io::Error> {
        self.connection.as_fd().try_clone_to_owned()
    }

    /// The session's name.
    #[must_use]
    pub fn session(&self) -> &str {
        &self.session
    }

    /// The book of the questions.
    #[must_use]
    pub const fn book(&self) -> &Book {
        &self.book
    }

    /// The book of the questions, to change.
    pub const fn book_mut(&mut self) -> &mut Book {
        &mut self.book
    }

    /// The events the daemon said since the last call, read as far as they
    /// came.
    ///
    /// # Errors
    ///
    /// [`Error`]: the connection failed or ended, or the daemon said what
    /// this does not read; the events read before it are lost with it,
    /// their descriptors closed.
    pub fn events(&mut self) -> Result<Vec<Event>, Error> {
        let mut events = Vec::new();
        loop {
            while let Some(received) = self.connection.received()? {
                events.push(read_event(
                    received.message,
                    received.descriptors,
                    received.cut,
                )?);
            }
            match self.connection.fill()? {
                Filled::Read => {}
                Filled::Waiting => return Ok(events),
                Filled::Ended => return Err(atomos_varlink::connection::Error::Ended.into()),
            }
        }
    }

    /// Tells the daemon `cookie` was ended for `reason`.
    pub fn tell_cancelled(&mut self, cookie: &Cookie, reason: Cancel) {
        let mut parameters = Map::new();
        parameters.insert("cookie".to_owned(), Value::String(cookie.0.clone()));
        parameters.insert("reason".to_owned(), Value::String(reason.word().to_owned()));
        self.send_oneway("Cancelled", parameters, Vec::new());
    }

    /// Tells the daemon a connection for `cookie` was refused.
    pub fn tell_refused(&mut self, cookie: &Cookie) {
        let mut parameters = Map::new();
        parameters.insert("cookie".to_owned(), Value::String(cookie.0.clone()));
        self.send_oneway("Refused", parameters, Vec::new());
    }

    /// Tells the daemon `presence`, where it differs from what it was
    /// last told; `pidfd` reads the pidfd of the process of a focused
    /// client, and is asked only then. A focused client whose pidfd could
    /// not be read is told as none focused, and recorded so: the next call
    /// reads it again, and tells it once it can be read -- what is told is
    /// what was sent, never more.
    pub fn tell_presence(
        &mut self,
        presence: &Presence,
        pidfd: impl FnOnce(&ClientId) -> Option<OwnedFd>,
    ) {
        if self.told.as_ref() == Some(presence) {
            return;
        }
        let focused = presence.focused.as_ref().and_then(pidfd);
        let told = Presence {
            locked: presence.locked,
            front: presence.front,
            focused: presence.focused.clone().filter(|_| focused.is_some()),
        };
        if self.told.as_ref() == Some(&told) {
            return;
        }
        let mut parameters = Map::new();
        parameters.insert("locked".to_owned(), Value::Bool(told.locked));
        parameters.insert("front".to_owned(), Value::Bool(told.front));
        parameters.insert("focused".to_owned(), Value::Bool(focused.is_some()));
        self.send_oneway("Presence", parameters, focused.into_iter().collect());
        self.told = Some(told);
    }

    fn send_oneway(&mut self, method: &str, parameters: Map<String, Value>, fds: Vec<OwnedFd>) {
        let mut call = Call::new(&format!("{INTERFACE}.{method}"), parameters);
        call.oneway = true;
        self.connection.send(&call.json(), fds);
    }

    /// Sends what is queued as far as the socket takes it.
    ///
    /// # Errors
    ///
    /// [`Error::Connection`]: the socket failed; [`Error::Behind`]: more
    /// than [`QUEUED_MOST`] bytes wait still.
    pub fn flush(&mut self) -> Result<(), Error> {
        let _all = self.connection.flush()?;
        match self.connection.queued() {
            queued if queued > QUEUED_MOST => Err(Error::Behind(queued)),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    use atomos_json::{Map, Value, json};
    use atomos_varlink::connection::{Connection, Descriptors, Filled};
    use atomos_varlink::message::{Call, Message, Reply};

    use super::{Book, Cookie, Event, Kind, Malformed, Refusal, is_word, read_event};

    fn reply(parameters: Value, continues: bool) -> Message {
        let Value::Object(parameters) = parameters else {
            panic!("an object")
        };
        Message::Reply(Reply {
            parameters,
            continues,
            error: None,
        })
    }

    fn descriptor() -> OwnedFd {
        OwnedFd::from(UnixStream::pair().expect("a pair").0)
    }

    fn opened() -> Value {
        json!({"opened": {"cookie": "c-1", "session": "2", "kind": "prompt"}})
    }

    /// Verifies: R22.34. Technique: boundary, partition. Oracle: specification.
    ///
    /// Roadmap M22.227. Boundary values of the length and an
    /// equivalence class of each byte outside the set.
    #[test]
    fn a_word_is_one_to_sixty_four_letters_digits_dashes_and_underscores() {
        assert!(is_word("a"));
        assert!(is_word(&"x".repeat(64)));
        assert!(is_word("c-1_A9"));
        for refused in ["", &"x".repeat(65), "a b", "a.b", "a/b", "\u{e9}", "a\0"] {
            assert!(!is_word(refused), "{refused:?}");
        }
    }

    /// Verifies: R22.34. Technique: partition. Oracle: specification.
    ///
    /// Roadmap M22.227. Equivalence classes of the two events, each
    /// in its one valid shape.
    #[test]
    fn an_opened_question_carries_its_one_end_and_an_ended_one_none() {
        let Event::Opened {
            cookie,
            session,
            kind,
            end: _,
        } = read_event(reply(opened(), true), vec![descriptor()], false).expect("read")
        else {
            panic!("an opened question");
        };
        assert_eq!(cookie, Cookie("c-1".to_owned()));
        assert_eq!(cookie.as_str(), "c-1");
        assert_eq!(cookie.to_string(), "c-1");
        assert_eq!(session, "2");
        assert_eq!(kind, Some(Kind::Prompt));
        let unknown = json!({"opened": {"cookie": "c", "session": "2", "kind": "grant"}});
        assert!(matches!(
            read_event(reply(unknown, true), vec![descriptor()], false),
            Ok(Event::Opened { kind: None, .. })
        ));
        let ended = read_event(
            reply(json!({"ended": {"cookie": "c-1"}}), true),
            Vec::new(),
            false,
        );
        assert!(matches!(ended, Ok(Event::Ended(cookie)) if cookie.as_str() == "c-1"));
        // Its end cut by the kernel, with none or some of what came: the
        // question alone is unreceived.
        for descriptors in [Vec::new(), vec![descriptor()]] {
            let cut = read_event(reply(opened(), true), descriptors, true);
            assert!(matches!(cut, Ok(Event::Unreceived(cookie)) if cookie.as_str() == "c-1"));
        }
    }

    /// Verifies: R22.34. Technique: syntax, partition. Oracle: specification.
    ///
    /// Roadmap M22.227. Partition of every other shape, each refused
    /// with its reason: the connection ends at any.
    #[test]
    fn whatever_else_the_daemon_says_is_malformed() {
        let call = Message::Call(Call::new("io.atomos.Login.Leader.Attend", Map::new()));
        assert_eq!(
            read_event(call, Vec::new(), false).err(),
            Some(Malformed::Call)
        );
        let failed = Message::Reply(Reply::failed(
            "org.varlink.service.MethodNotFound",
            Map::new(),
        ));
        assert_eq!(
            read_event(failed, Vec::new(), false).err(),
            Some(Malformed::Failed(
                "org.varlink.service.MethodNotFound".to_owned()
            ))
        );
        assert_eq!(
            read_event(reply(opened(), false), vec![descriptor()], false).err(),
            Some(Malformed::Stopped)
        );
        for shape in [
            json!({}),
            json!({"opened": {"cookie": "c", "session": "2", "kind": "prompt"}, "ended": {"cookie": "c"}}),
            json!({"opened": "c"}),
            json!({"started": {"cookie": "c"}}),
        ] {
            assert_eq!(
                read_event(reply(shape.clone(), true), Vec::new(), false).err(),
                Some(Malformed::Shape),
                "{shape}"
            );
        }
        for (event, field) in [
            (
                json!({"opened": {"session": "2", "kind": "prompt"}}),
                "cookie",
            ),
            (
                json!({"opened": {"cookie": "a b", "session": "2", "kind": "prompt"}}),
                "cookie",
            ),
            (
                json!({"opened": {"cookie": "c", "session": 2, "kind": "prompt"}}),
                "session",
            ),
            (json!({"opened": {"cookie": "c", "session": "2"}}), "kind"),
            (json!({"ended": {"cookie": ""}}), "cookie"),
        ] {
            let descriptors = if field == "cookie" && event.get("ended").is_some() {
                Vec::new()
            } else {
                vec![descriptor()]
            };
            assert_eq!(
                read_event(reply(event.clone(), true), descriptors, false).err(),
                Some(Malformed::Field(field)),
                "{event}"
            );
        }
        assert_eq!(
            read_event(reply(opened(), true), Vec::new(), false).err(),
            Some(Malformed::Descriptors(0, 1))
        );
        assert_eq!(
            read_event(
                reply(opened(), true),
                vec![descriptor(), descriptor()],
                false
            )
            .err(),
            Some(Malformed::Descriptors(2, 1))
        );
        assert_eq!(
            read_event(
                reply(json!({"ended": {"cookie": "c"}}), true),
                vec![descriptor()],
                false
            )
            .err(),
            Some(Malformed::Descriptors(1, 0))
        );
        let cut = read_event(
            reply(json!({"ended": {"cookie": "c"}}), true),
            Vec::new(),
            true,
        )
        .err();
        assert_eq!(cut, Some(Malformed::Cut));
        assert_eq!(
            cut.map(|malformed| malformed.to_string()).as_deref(),
            Some("the login daemon sent descriptors, cut, where its event takes none")
        );
    }

    /// Verifies: R22.34. Technique: partition, state-transition. Oracle: specification.
    ///
    /// Roadmap M22.227 (attacker review F4). Partition of origins:
    /// another session, a kind not served, a second end for a cookie
    /// served, an ended cookie -- each refused; the first end of a new
    /// cookie of this session served.
    #[test]
    fn a_connection_is_admitted_once_for_a_live_question_of_this_session_alone() {
        let display = atomos_wayland_server::Display::<()>::new(atomos_wayland::quota::IDS)
            .expect("a display");
        let (_ours, theirs) = UnixStream::pair().expect("a pair");
        let client = display
            .handle()
            .insert_client(theirs, std::sync::Arc::new(Unattached))
            .expect("a client")
            .id();
        let mut book = Book::default();
        let cookie = Cookie("q".to_owned());
        assert_eq!(
            book.admits("2", true, &cookie, "3", Some(Kind::Prompt)),
            Err(Refusal::OtherSession)
        );
        assert_eq!(
            book.admits("2", false, &cookie, "2", Some(Kind::Prompt)),
            Err(Refusal::Away)
        );
        assert_eq!(
            book.admits("2", true, &cookie, "2", None),
            Err(Refusal::Kind)
        );
        assert_eq!(
            book.admits("2", true, &cookie, "2", Some(Kind::Prompt)),
            Ok(Kind::Prompt)
        );
        assert_eq!(
            Kind::Prompt.role(),
            atomos_wayland_protocols::role::ShellRole::Prompt
        );
        book.serve(cookie.clone(), client.clone());
        assert_eq!(
            book.admits("2", true, &cookie, "2", Some(Kind::Prompt)),
            Err(Refusal::Twice)
        );
        assert_eq!(book.end(&cookie), Some(client.clone()));
        assert_eq!(
            book.admits("2", true, &cookie, "2", Some(Kind::Prompt)),
            Err(Refusal::Ended)
        );
        // An end of a cookie never served is remembered too, once.
        let early = Cookie("early".to_owned());
        assert_eq!(book.end(&early), None);
        assert_eq!(book.end(&early), None);
        assert_eq!(
            book.admits("2", true, &early, "2", Some(Kind::Prompt)),
            Err(Refusal::Ended)
        );
        // Every live one ended at once; a client gone forgets its own.
        book.serve(Cookie("a".to_owned()), client.clone());
        book.serve(Cookie("b".to_owned()), client.clone());
        assert_eq!(book.end_all().len(), 2);
        assert_eq!(book.live, Vec::new());
        book.serve(Cookie("c".to_owned()), client.clone());
        book.forget_gone(|_| false);
        assert_eq!(book.live.len(), 1);
        book.forget_gone(|gone| *gone == client);
        assert_eq!(book.live, Vec::new());
    }

    /// Verifies: R22.33. Technique: boundary. Oracle: specification.
    ///
    /// Boundary at `ENDED_KEPT`.
    #[test]
    fn the_ended_cookies_remembered_are_bounded_oldest_forgotten_first() {
        let mut book = Book::default();
        for index in 0..=super::ENDED_KEPT {
            let _ = book.end(&Cookie(format!("c{index}")));
        }
        assert_eq!(book.ended.len(), super::ENDED_KEPT);
        assert!(!book.ended.contains(&Cookie("c0".to_owned())));
        assert!(
            book.ended
                .contains(&Cookie(format!("c{}", super::ENDED_KEPT)))
        );
    }

    /// Verifies: R22.33. Technique: boundary. Oracle: specification.
    ///
    /// Boundary at `QUEUED_MOST`: the daemon's end never read, refusals told
    /// until the socket and the queue fill.
    #[test]
    fn a_daemon_that_reads_nothing_is_given_up_once_its_queue_is_full() {
        let (_daemon, ours) = UnixStream::pair().expect("a pair");
        let mut questions = super::Questions::attend(ours, "2");
        let cookie = Cookie("c".repeat(super::WORD_MOST));
        let mut told = 0_usize;
        let behind = loop {
            questions.tell_refused(&cookie);
            told += 1;
            match questions.flush() {
                Ok(()) => assert!(told < 1_000_000, "never behind"),
                Err(error) => break error,
            }
        };
        let super::Error::Behind(queued) = behind else {
            panic!("{behind:?}")
        };
        assert!(queued > super::QUEUED_MOST, "{queued}");
        assert!(queued < super::QUEUED_MOST + super::LIMIT, "{queued}");
        assert!(behind.to_string().contains("unread"));
    }

    /// Verifies: R22.35. Technique: state-transition. Oracle: specification.
    ///
    /// Roadmap M22.227 (presence facts). The pidfd is read only where the
    /// presence differs from what was told; one that cannot be read is
    /// told as none focused, read again at the next call without a second
    /// message, and told once it can be read; the same presence then reads
    /// nothing and tells nothing.
    #[test]
    fn presence_is_read_and_told_only_where_it_differs_from_what_was_told() {
        let display = atomos_wayland_server::Display::<()>::new(atomos_wayland::quota::IDS)
            .expect("a display");
        let (_ours, theirs) = UnixStream::pair().expect("a pair");
        let client = display
            .handle()
            .insert_client(theirs, std::sync::Arc::new(Unattached))
            .expect("a client")
            .id();
        let (daemon, ours) = UnixStream::pair().expect("a pair");
        let mut questions = super::Questions::attend(ours, "2");
        let presence = super::Presence {
            locked: false,
            front: true,
            focused: Some(client),
        };
        let mut reads = 0;
        questions.tell_presence(&presence, |_| {
            reads += 1;
            None
        });
        questions.tell_presence(&presence, |_| {
            reads += 1;
            None
        });
        questions.tell_presence(&presence, |_| {
            reads += 1;
            Some(descriptor())
        });
        questions.tell_presence(&presence, |_| {
            reads += 1;
            None
        });
        assert_eq!(reads, 3);
        questions.flush().expect("sent");
        let mut daemon = Connection::new(daemon, super::LIMIT, Descriptors::Taken);
        while daemon.fill().expect("read") == Filled::Read {}
        let mut told = Vec::new();
        while let Some(received) = daemon.received().expect("a message") {
            let Message::Call(call) = received.message else {
                panic!("a call")
            };
            told.push((
                call.method,
                call.parameters.get("focused").cloned(),
                received.descriptors.len(),
            ));
        }
        let presence = "io.atomos.Login.Leader.Presence".to_owned();
        assert_eq!(
            told,
            [
                ("io.atomos.Login.Leader.Attend".to_owned(), None, 0),
                (presence.clone(), Some(Value::Bool(false)), 0),
                (presence, Some(Value::Bool(true)), 1),
            ]
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R22.34. Technique: property. Oracle: invariant.
        ///
        /// Roadmap M22.227. Over any cookie, session and kind, 0 to 2
        /// descriptors and the kernel's cut or none: an opened question is
        /// read exactly where its cookie and session are words, and then
        /// it is unreceived where the kernel cut its end, else read with
        /// its one descriptor, its kind known or not; anything else is
        /// malformed.
        #[test]
        fn an_opened_question_is_read_exactly_where_it_is_well_formed(
            cookie in "[a-z0-9_.-]{0,66}",
            session in "[A-Z0-9_ -]{0,3}",
            kind in "(prompt|grant|)",
            count in 0_usize..3,
            cut in proptest::prelude::any::<bool>(),
        ) {
            let event = json!({"opened": {"cookie": cookie, "session": session, "kind": kind}});
            let descriptors = (0..count).map(|_| descriptor()).collect();
            let read = read_event(reply(event, true), descriptors, cut);
            let words = is_word(&cookie) && is_word(&session);
            proptest::prop_assert_eq!(read.is_ok(), words && (cut || count == 1), "{:?}", read);
            proptest::prop_assert_eq!(
                matches!(read, Ok(Event::Unreceived(_))),
                words && cut
            );
            if let Ok(Event::Opened { kind: known, .. }) = read {
                proptest::prop_assert_eq!(known.is_some(), kind == "prompt");
            }
        }
    }

    #[derive(Debug)]
    struct Unattached;

    impl atomos_wayland_server::ClientData for Unattached {}
}
