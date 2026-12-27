// SPDX-License-Identifier: Apache-2.0

//! The daemon's socket, served: each connection identified as it is
//! accepted (`caller`), a thread of its own for the greeter's and a lock
//! screen's, and nothing at all for anybody else's -- the connection is
//! closed at once, holds no place and gets no answer, so that no other
//! process can fill the places the greeter needs.
//!
//! A connection is a conversation of calls (`protocol`), one at a time:
//! the greeter lists the people, begins an authentication, answers its
//! prompts, and starts the session of the person authenticated; a lock
//! screen begins and answers for its own person and learns whether the
//! answer was right; root -- PAM's program for the console's `login` and
//! polkit's helper -- does the same for any person. Every answer is handed
//! to PAM in its normal form, and every attempt is counted against its
//! account by the one throttle, whoever makes it (decision 0270): the way
//! a person came to the machine changes nothing of either.

use std::io::{Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_journal::Priority;
use atomos_journal::message as catalogue;
use atomos_password_policy::blocklist::Blocklist;
use atomos_password_policy::normalisation;
use atomos_password_policy::policy::Policy;
use atomos_password_policy::throttle::{Place, Throttle};
use atomos_peer::Roots;
use atomos_secret::{Bytes, SecretBox, SecretString};
use atomos_user_database::Database;

use crate::authentication::{self, Authentication, Event, Outcome};
use crate::caller::{self, Caller};
use crate::people::{self, Account, Listed};
use crate::places::{Held, Places};
use crate::protocol::{
    self, Call, Error, Method, Note, NoteKind, PromptStyle, Reply, Step, Unreadable,
};
use crate::say;
use crate::session::Sessions;

/// The most connections served at once: the greeter's and lock screens',
/// with room for a restart of either while the old connection closes. The
/// last of them is kept for the greeter.
pub const MOST_CONNECTIONS: usize = 8;

/// What a person whose password is on the list of compromised passwords is
/// told when it was right (NIST SP 800-63B-4, 3.1.1.2: evidence of
/// compromise, the one reason to change a password).
pub const COMPROMISED: &str = "This password is on the list of passwords known from breaches, \
                               which are guessed first: change it now.";

/// The bytes read from a connection at a time.
const CHUNK: usize = 4096;

/// How the daemon tells who a connection is from, given how to list the
/// persons: asked only where who it is depends on them.
pub type Identify = dyn Fn(&UnixStream, &dyn Fn() -> Listed) -> Caller + Send + Sync;

/// What the daemon serves with.
pub struct Daemon {
    /// The user database, asked at each connection and at each listing
    /// of the persons.
    pub accounts: Lookup,
    /// The PAM stacks' directory: `None` for `/etc/pam.d`, a test's
    /// otherwise.
    pub confdir: Option<PathBuf>,
    /// Every account's failed attempts.
    pub throttle: Mutex<Throttle>,
    /// The list of compromised passwords a password that was right is
    /// looked up in: the common one every machine carries, but in a test.
    pub list: Blocklist<'static>,
    /// What starts a session.
    pub sessions: Box<dyn Sessions + Send + Sync>,
    /// The time now, in seconds since the epoch.
    pub clock: fn() -> u64,
    /// How long a person's answer is waited for.
    pub answer_within: Duration,
    /// How long PAM's next step is waited for.
    pub step_within: Duration,
    /// Who a connection is.
    pub identify: Box<Identify>,
    /// The connections served now, each given back as it ends.
    pub served: Places,
    /// The transactions whose threads run now, each given back as its
    /// thread ends.
    pub running: Arc<Places>,
}

impl std::fmt::Debug for Daemon {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Daemon")
            .field("accounts", &self.accounts)
            .field("confdir", &self.confdir)
            .finish_non_exhaustive()
    }
}

/// How often a refused connection is said: once a minute at most, so that
/// a process that connects again and again does not fill the journal.
const HUSHED_FOR: Duration = Duration::from_secs(60);

/// When a line of one kind was last said, and how many were passed over
/// since: such lines said at most once a minute.
#[derive(Debug, Default)]
pub struct Hush {
    /// The last line's time, and the lines passed over since.
    last: Mutex<Option<(Instant, u64)>>,
}

impl Hush {
    /// Whether a line may be said at `now`: what to say after it of the
    /// lines passed over since the last; `None` where it is passed over
    /// itself.
    fn heard(&self, now: Instant) -> Option<String> {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        let passed = match *last {
            Some((when, ref mut passed)) if now.duration_since(when) < HUSHED_FOR => {
                *passed += 1;
                return None;
            }
            Some((_, passed)) => passed,
            None => 0,
        };
        *last = Some((now, 0));
        Some(if passed > 0 {
            format!(" ({passed} more since the last line)")
        } else {
            String::new()
        })
    }
}

<<<<<<< HEAD
/// The user database as the daemon asks it: the greeter's account's uid
/// kept from its last answer, so that the greeter it named once is still
/// the greeter while it does not answer -- told that nobody can be listed
/// just now, rather than closed and started again until its unit gives up
/// (decision 0317 point 4) -- and its silence said as `hush` lets it.
#[derive(Debug)]
pub struct Lookup {
    /// The database.
    database: Database,
    /// The greeter's account's uid, as the database last named it.
    greeter: Mutex<Option<u32>>,
    /// How often the database's silence is said.
    hush: Hush,
    /// How often records the database answered and systemd's rules
    /// refuse are said.
    left_out: Hush,
}

impl Lookup {
    /// `database`, asked by the daemon; nothing of it known yet.
    #[must_use]
    pub fn new(database: Database) -> Self {
        Self {
            database,
            greeter: Mutex::new(None),
            hush: Hush::default(),
            left_out: Hush::default(),
        }
    }

    /// The database.
    #[must_use]
    pub const fn database(&self) -> &Database {
        &self.database
    }

    /// The persons the database lists, and the greeter's account's uid:
    /// where it does not answer, no persons -- a person is never let in on
    /// an account nobody could look up -- and the greeter's uid it last
    /// named, its silence said once a minute at most.
    #[must_use]
    pub fn listed(&self) -> Listed {
        // Held only once the database answered, never while it is waited
        // for.
        let answer = self.database.users();
        let mut greeter = self.greeter.lock().unwrap_or_else(PoisonError::into_inner);
        match answer {
            Ok(listing) => {
                if let Some(left_out) = listing.left_out()
                    && let Some(more) = self.left_out.heard(Instant::now())
                {
                    say!(Priority::Warning, "{left_out}{more}");
                }
                *greeter = listing
                    .users
                    .iter()
                    .find(|user| user.name == caller::GREETER_ACCOUNT)
                    .map(|user| user.uid);
                Listed {
                    people: Some(people::of(&listing.users)),
                    greeter: *greeter,
                }
            }
            Err(error) => {
                if let Some(more) = self.hush.heard(Instant::now()) {
                    say!(
                        Priority::Error,
                        "no account is listed: {}{more}",
                        atomos_error::said(&error)
                    );
                }
                Listed {
                    people: None,
                    greeter: *greeter,
                }
            }
        }
    }
}

/// Who `stream`'s process is, as the kernel and logind say, judged under
/// `roots` -- the machine's, [`Roots::machine`], but in a test: the user it
/// ran as -- [`Caller::Root`] where that is `root`, [`caller::ROOT`] but in
/// a test -- and otherwise the session of one of [`caller::SESSIONS`] it
/// is in (`atomos_peer::Caller::judged_session`), as `caller::of` reads
/// them. A process that cannot be judged -- in no session answered, ended
/// while it was judged, outside the daemon's PID namespace -- is nobody it
/// answers, and why is said, as `hush` lets it: once a minute, with how
/// many more were refused. The persons and the greeter are `listed` only
/// for the leader of a session of a kind answered (`caller::of`): neither
/// root, nor a process refused, nor any other process of a session asks
/// the user database.
||||||| 342d21d3e4d
/// Who `stream`'s process is, as the kernel and logind say, judged under
/// `roots` -- the machine's, [`Roots::machine`], but in a test: the user it
/// ran as -- [`Caller::Root`] where that is `root`, [`caller::ROOT`] but in
/// a test -- and otherwise the session of one of [`caller::SESSIONS`] it
/// is in (`atomos_peer::Caller::judged_session`), as `caller::of` reads
/// them. A process that cannot be judged -- in no session answered, ended
/// while it was judged, outside the daemon's PID namespace -- is nobody it
/// answers, and why is said, as `hush` lets it: once a minute, with how
/// many more were refused.
=======
/// Who `stream`'s process is, as the kernel, the control groups and logind
/// say, judged under `roots` -- the machine's, [`Roots::machine`], but in a
/// test: by the user it ran as, [`Caller::Root`] where that is `root`,
/// [`caller::ROOT`] but in a test; the greeter where that is the
/// greeter's account, `greeter`, and the process is of the login screen's
/// unit in that account's session slice (`atomos_peer::Caller::
/// judged_in_session`, [`caller::greeter_unit`]); and otherwise the
/// session of [`caller::SESSIONS`] it leads (`atomos_peer::Caller::
/// judged_session`), as `caller::of` reads it. A process that cannot be
/// judged -- of no unit or session answered, ended while it was judged,
/// outside the daemon's PID namespace -- is nobody it answers, and why is
/// said, as `hush` lets it: once a minute, with how many more were
/// refused.
>>>>>>> 6465ca1304e
#[must_use]
pub fn identified(
    stream: &UnixStream,
    listed: &dyn Fn() -> Listed,
    (roots, root): (&Roots, u32),
    hush: &Hush,
) -> Caller {
    let judged = atomos_peer::Caller::of(stream).and_then(|named| {
        let uid = named.user().uid();
        if uid == root {
            Ok(Caller::Root)
        } else if greeter == Some(uid) {
            named
                .judged_in_session(roots, &caller::greeter_unit())
                .map(|_| Caller::Greeter)
        } else {
            named
                .judged_session(roots, &caller::SESSIONS)
                .map(|judged| caller::of(judged.verdict(), judged.user().uid(), people))
        }
    });
    match judged {
<<<<<<< HEAD
        Ok(None) => Caller::Root,
        Ok(Some(judged)) => caller::of(judged.verdict(), judged.user().uid(), listed),
||||||| 342d21d3e4d
        Ok(None) => Caller::Root,
        Ok(Some(judged)) => caller::of(judged.verdict(), judged.user().uid(), greeter, people),
=======
        Ok(caller) => caller,
>>>>>>> 6465ca1304e
        Err(refusal) => {
            if let Some(more) = hush.heard(Instant::now()) {
                say!(
                    Priority::Info,
                    "a connection is not answered: {}{more}",
                    atomos_error::said(&refusal)
                );
            }
            Caller::Other
        }
    }
}

/// Serves `listener` for as long as the daemon runs.
///
/// A connection the kernel could not hand over is passed by: `accept`
/// fails only for one its client aborted, or where the process has no
/// descriptor left, which [`MOST_CONNECTIONS`] keeps it far from.
pub fn serve(listener: &UnixListener, daemon: &Arc<Daemon>) {
    for stream in listener.incoming().flatten() {
        // Asked once a connection at most, and only where it is needed:
        // to tell who it is from, or to serve it.
        let listed = std::cell::OnceCell::new();
        let list = || listed.get_or_init(|| daemon.accounts.listed()).clone();
        let caller = (daemon.identify)(&stream, &list);
        if caller == Caller::Other {
            continue;
        }
        let people = list().people;
        // The last place is the greeter's alone: lock screens that hold
        // every other never keep the machine's screen from its greeter.
        let most = if caller == Caller::Greeter {
            MOST_CONNECTIONS
        } else {
            MOST_CONNECTIONS - 1
        };
        // The connection's place among those served, given back when the
        // thread that serves it ends however it ends -- or, never made, with
        // the closure that owned it.
        let Some(serving) = Held::take(Arc::clone(daemon), served, most) else {
            say!(
                Priority::Warning,
                "a connection of {} refused: {most} are served already",
                caller.who()
            );
            continue;
<<<<<<< HEAD
        };
        // A thread that could not be made ends the connection, which the
        // closure owned, and gives its place back with it.
        let _ = std::thread::Builder::new()
||||||| 342d21d3e4d
        }
        let serving = Arc::clone(daemon);
        let spawned = std::thread::Builder::new()
=======
        }
        // Who is answered, as who is not is: once a connection, at the
        // level of a trace, as root's every `verify` is one.
        say!(
            Priority::Debug,
            "a connection of {} is answered",
            caller.who()
        );
        let serving = Arc::clone(daemon);
        let spawned = std::thread::Builder::new()
>>>>>>> 6465ca1304e
            .name("connection".to_owned())
            .spawn(move || {
                Connection {
                    daemon: serving.holder(),
                    caller,
                    people,
                    state: State::Idle,
                }
                .serve(&stream);
            });
    }
}

/// The connections a daemon serves.
fn served(daemon: &Arc<Daemon>) -> &Places {
    &daemon.served
}

/// A connection's frames, read into a buffer that is wiped when it goes:
/// it is made large enough at the start never to move -- a buffer that
/// grows leaves its old bytes behind, unwiped -- and holds what came after
/// a frame's NUL for the next.
struct Frames<'stream> {
    /// The connection.
    stream: Uninterrupted<&'stream UnixStream>,
    /// What came and is not yet a frame.
    pending: SecretBox<Vec<u8>>,
}

impl<'stream> Frames<'stream> {
    /// Frames of `stream`.
    fn of(stream: Uninterrupted<&'stream UnixStream>) -> Self {
        Self {
            stream,
            pending: SecretBox::new(Box::new(Vec::with_capacity(protocol::LONGEST + CHUNK))),
        }
    }

    /// The next frame: the bytes before the NUL, wiped when they go; `None`
    /// at the end of the stream, after the connection's silence outlasted
    /// its timeout, or where no NUL comes within [`protocol::LONGEST`]
    /// bytes.
    fn next(&mut self) -> Option<Bytes> {
        let pending = self.pending.expose_secret_mut();
        loop {
            if let Some(end) = pending.iter().position(|&byte| byte == 0) {
                // A NUL that came in the same read as the bytes past the
                // longest still ends a frame too long.
                if end >= protocol::LONGEST {
                    return None;
                }
                let frame = atomos_secret::bytes(&pending[..end]);
                pending.drain(..=end);
                return Some(frame);
            }
            if pending.len() >= protocol::LONGEST {
                return None;
            }
            let filled = pending.len();
            pending.resize(filled + CHUNK, 0);
            // An end, a silence past the timeout and an error all end the
            // connection.
            let count = self.stream.read(&mut pending[filled..]).unwrap_or(0);
            pending.truncate(filled + count);
            if count == 0 {
                return None;
            }
        }
    }
}

/// What a step follows: a call that handed no answer, or an answer --
/// whose failure is counted -- with the answers to secret prompts so far.
enum Following {
    /// `Begin`, which handed none.
    Begin,
    /// An answer.
    Answer {
        /// The answers to secret prompts so far, in their normal form.
        secrets: Vec<SecretString>,
    },
}

/// Where a connection's authentication is. Between two calls no failure
/// is pending: an answer's failure is counted, and taken back or kept,
/// before the call that handed it is answered.
enum State {
    /// None under way.
    Idle,
    /// Under way, for the account.
    Asking {
        /// The transaction.
        authentication: Authentication,
        /// The account.
        account: String,
        /// How the prompt the next answer is for asks.
        prompt: PromptStyle,
        /// The answers to secret prompts so far, in their normal form:
        /// looked up in the list once the person is authenticated.
        secrets: Vec<SecretString>,
    },
    /// The greeter's person is authenticated.
    Authenticated {
        /// The account.
        account: String,
    },
}

/// One connection, served.
struct Connection<'daemon> {
    daemon: &'daemon Daemon,
    caller: Caller,
    /// The persons as the database last listed them on this connection:
    /// none where it did not answer.
    people: Option<Vec<Account>>,
    state: State,
}

impl Connection<'_> {
    /// Serves the connection to its end; an authentication under way ends
    /// with it, as its transaction's answers are dropped.
    fn serve(mut self, stream: &UnixStream) {
        // A connection silent longer than a person is given to answer, and
        // PAM to judge it, while an authentication is under way is ended:
        // no client holds a transaction by saying nothing. Within it, an
        // answer too late for its prompt is still told so. An idle one --
        // the greeter on its list of people, a lock screen on its clock --
        // is kept however long it is silent: a client connects once, and
        // one that lost its connection ends and is started again by its
        // unit before it connects anew; only the login screen's unit, a
        // lock screen's leader or root holds one at all.
        // Read and written through `Uninterrupted` (§5d rule 38): a stop and
        // a continue -- a debugger, the cgroup's freezer -- never end a
        // connection, only its silence does.
        let silence = self.daemon.answer_within + self.daemon.step_within;
        let mut frames = Frames::of(Uninterrupted::unbounded(stream));
        let mut writer = Uninterrupted::new(stream, silence);
        loop {
            let under_way = !matches!(self.state, State::Idle);
            frames
                .stream
                .set_deadline(under_way.then(|| Instant::now() + silence));
            let Some(frame) = frames.next() else {
                break;
            };
            let reply = match protocol::read(frame.expose_secret()) {
                Err(Unreadable::Malformed) => break,
                Err(Unreadable::Refused(failure)) => Some(Reply::Varlink(failure.reply())),
                Ok(Call { method, oneway }) => {
                    let reply = self.answer(method);
                    (!oneway).then_some(reply)
                }
            };
            drop(frame);
            if let Some(reply) = reply
                && writer.write_all(&protocol::write(&reply)).is_err()
            {
                break;
            }
        }
    }

    /// The throttle, held.
    fn throttle(&self) -> std::sync::MutexGuard<'_, Throttle> {
        self.daemon
            .throttle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The failure counted for `account`'s answer settled: taken back where
    /// it spent no guess, the run ended where it was right.
    fn settle(&self, account: &str, right: bool) {
        let mut throttle = self.throttle();
        let written = if right {
            throttle.succeeded(account)
        } else {
            throttle.refund(account)
        };
        if let Err(error) = written {
            say!(Priority::Error, "{}", atomos_error::said(&error));
        }
    }

    /// Who the caller is, for the journal.
    fn who(&self) -> &'static str {
        self.caller.who()
    }

    /// The reply to a call.
    fn answer(&mut self, method: Method) -> Reply {
        match method {
            Method::Service(reply) => Reply::Varlink(reply),
            // Asked anew each time: a greeter told that nobody can be listed
            // just now asks again, and is answered once the database is.
            Method::ListPeople => match self.caller {
                Caller::Greeter => {
                    self.people = self.daemon.accounts.listed().people;
                    self.people
                        .as_ref()
                        .map_or(Reply::Error(Error::Unavailable), |people| {
                            Reply::People(
                                people
                                    .iter()
                                    .map(|account| account.person.clone())
                                    .collect(),
                            )
                        })
                }
                Caller::Session { .. } | Caller::Root | Caller::Other => {
                    Reply::Error(Error::NotPermitted)
                }
            },
            Method::Begin { account } => self.begin(account),
            Method::Answer { answer } => self.answered(answer),
            Method::Cancel => match std::mem::replace(&mut self.state, State::Idle) {
                State::Idle => Reply::Error(Error::NotAuthenticating),
                State::Asking { .. } | State::Authenticated { .. } => Reply::Done,
            },
            Method::StartSession => self.start(),
        }
    }

    /// `Begin`: the account checked against the caller, the throttle
    /// asked, the transaction begun -- one under way before given up.
    fn begin(&mut self, account: Option<String>) -> Reply {
        let account = match (&self.caller, account) {
            (Caller::Greeter | Caller::Root, Some(account)) => account,
            (Caller::Session { account }, None) => account.clone(),
            (Caller::Session { account: own }, Some(account)) if *own == account => account,
            _ => return Reply::Error(Error::NotPermitted),
        };
        // Nobody is authenticated on an account the database could not
        // look up: unavailable, not unknown.
        let Some(people) = &self.people else {
            return Reply::Error(Error::Unavailable);
        };
        if !people.iter().any(|person| person.person.account == account) {
            return Reply::Error(Error::NoSuchPerson { account });
        }
        self.state = State::Idle;
        let now = (self.daemon.clock)();
        let waits = self.throttle().waits(&account, now);
        if let Some(seconds) = waits {
            return self.locked_out(&account, seconds);
        }
        let begun = Authentication::begin(
            &account,
            self.caller.account(),
            self.daemon.confdir.clone(),
            self.daemon.answer_within,
            &self.daemon.running,
        );
        let Some(authentication) = begun else {
            say!(
                Priority::Warning,
                "{} asked to authenticate {account}: {} transactions run already",
                self.who(),
                authentication::MOST_RUNNING
            );
            return Reply::Error(Error::Unavailable);
        };
        self.after(authentication, account, Following::Begin)
    }

    /// The account's next attempt waits `seconds`: said, and the caller
    /// told.
    fn locked_out(&self, account: &str, seconds: u64) -> Reply {
        say!(
            Priority::Notice,
            "{} asked to authenticate {account}: locked out for {seconds} s",
            self.who()
        );
        Reply::Error(Error::LockedOut { seconds })
    }

    /// `Answer`: the answer in its normal form, its failure counted
    /// against the account, the answer handed to the transaction, and its
    /// next step. Refused for the throttle, the transaction is given up.
    fn answered(&mut self, answer: SecretString) -> Reply {
        let State::Asking {
            authentication,
            account,
            prompt,
            secrets,
        } = std::mem::replace(&mut self.state, State::Idle)
        else {
            return Reply::Error(Error::NotAuthenticating);
        };
        let normal = normalisation::normalised(answer.expose_secret());
        drop(answer);
        let secrets = kept(secrets, prompt, &normal);
        let now = (self.daemon.clock)();
        let place = self.throttle().begin(&account, now);
        match place {
            Ok(Place::Taken) => {}
            Ok(Place::Waits(seconds)) => return self.locked_out(&account, seconds),
            Err(unkept) => {
                // A guess that could not be counted is not made.
                say!(Priority::Error, "{}", atomos_error::said(&unkept));
                return Reply::Error(Error::Unavailable);
            }
        }
        if !authentication.answer(normal) {
            self.settle(&account, false);
            return Reply::Error(Error::Unavailable);
        }
        self.after(authentication, account, Following::Answer { secrets })
    }

    /// The transaction's next step, as the reply. Where it `follows` an
    /// answer, with the secret ones so far, its failure counted, and settled
    /// only by the transaction's end: a right answer ends the account's
    /// run, a verdict that is no wrong guess takes the failure back, and a
    /// wrong guess keeps it, as does a verdict that never comes. A prompt
    /// that follows an answer settles nothing: a module may have judged
    /// the answer and a later one ask again, so the failure stays counted
    /// -- given up there, the guess was still made.
    fn after(
        &mut self,
        authentication: Authentication,
        account: String,
        follows: Following,
    ) -> Reply {
        let next = authentication.next(self.daemon.step_within);
        let settled = match &next {
            Ok(Event::Ended {
                outcome: Outcome::Authenticated,
                ..
            }) => Some(true),
            Ok(Event::Ended {
                outcome: Outcome::Refused(_) | Outcome::Unavailable(_),
                ..
            }) => Some(false),
            Ok(
                Event::Asked { .. }
                | Event::Ended {
                    outcome: Outcome::Guessed(_),
                    ..
                },
            )
            | Err(_) => None,
        };
        let secrets = match follows {
            Following::Begin => Vec::new(),
            Following::Answer { secrets } => {
                if let Some(right) = settled {
                    self.settle(&account, right);
                }
                secrets
            }
        };
        match next {
            Ok(Event::Asked { notes, prompt }) => {
                self.state = State::Asking {
                    authentication,
                    account,
                    prompt: prompt.style,
                    secrets,
                };
                Reply::Step(Step {
                    notes,
                    prompt: Some(prompt),
                })
            }
            Ok(Event::Ended { notes, outcome }) => self.ended(account, notes, outcome, &secrets),
            Err(_) => Reply::Error(Error::Unavailable),
        }
    }

    /// The transaction ended: said, and the greeter's person authenticated
    /// where it succeeded -- told, where a password it was given is on the
    /// list of compromised passwords, that it is to be changed.
    fn ended(
        &mut self,
        account: String,
        mut notes: Vec<Note>,
        outcome: Outcome,
        secrets: &[SecretString],
    ) -> Reply {
        let (message, status) = authentication::recorded(outcome);
        let status = status.map(atomos_pam::Status::name);
        let mut fields = vec![
            (catalogue::ACCOUNT, account.as_str()),
            (catalogue::CALLER, self.caller.word()),
        ];
        if let Some(status) = &status {
            fields.push((catalogue::STATUS, status.as_str()));
        }
        crate::record(
            Priority::Notice,
            message,
            &fields,
            format_args!(
                "{} asked to authenticate {account}: {}",
                self.who(),
                authentication::said(outcome)
            ),
        );
        match outcome {
            Outcome::Authenticated => {
                if secrets
                    .iter()
                    .any(|secret| Policy::compromised(secret.expose_secret(), &self.daemon.list))
                {
                    say!(
                        Priority::Warning,
                        "the password of {account} is on the list of compromised passwords: \
                         it is to be changed"
                    );
                    notes.push(Note {
                        kind: NoteKind::Error,
                        text: COMPROMISED.to_owned(),
                    });
                }
                if self.caller == Caller::Greeter {
                    self.state = State::Authenticated { account };
                }
                Reply::Step(Step {
                    notes,
                    prompt: None,
                })
            }
            Outcome::Guessed(_) | Outcome::Refused(_) => {
                Reply::Error(Error::AuthenticationFailed { notes })
            }
            Outcome::Unavailable(_) => Reply::Error(Error::Unavailable),
        }
    }

    /// `StartSession`: the greeter's authenticated person's session.
    fn start(&mut self) -> Reply {
        if self.caller != Caller::Greeter {
            return Reply::Error(Error::NotPermitted);
        }
        let State::Authenticated { account } = &self.state else {
            return Reply::Error(Error::NotAuthenticated);
        };
        let account = account.clone();
        self.state = State::Idle;
        match self.daemon.sessions.start(&account) {
            Ok(()) => {
                say!(Priority::Notice, "the session of {account} is started");
                Reply::Done
            }
            Err(error) => {
                say!(
                    Priority::Error,
                    "the session of {account} could not be started: {}",
                    atomos_error::said(&error)
                );
                Reply::Error(Error::SessionFailed)
            }
        }
    }
}

/// The answers a transaction keeps for the list: `answer` added where it
/// answered a prompt for a secret. A visible answer -- a name, a code a
/// device shows -- is no password, and is never looked up: a person told
/// to change a password over their name would be told something false.
fn kept(
    mut secrets: Vec<SecretString>,
    prompt: PromptStyle,
    answer: &SecretString,
) -> Vec<SecretString> {
    if prompt == PromptStyle::Secret {
        secrets.push(answer.clone());
    }
    secrets
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::path::Path;

    use atomos_peer::Roots;
    use atomos_secret::SecretString;

    use super::{CHUNK, Frames, HUSHED_FOR, Hush, Lookup, identified, kept};
    use crate::caller::Caller;
    use crate::people::{Account, Listed};
    use crate::protocol::{Person, PromptStyle};

    /// A user no process runs as, `(uid_t) -1`: root's in the tests that
    /// judge no root.
    const NO_ROOT: u32 = u32::MAX;

    /// Roots under `at` in which this test's own process leads session
    /// `c1` of `class` opened through `service` -- or, `leading` unset, is
    /// a process the session started.
    fn sessioned(at: &Path, class: &str, service: &str, leading: bool) -> Roots {
        let uid = atomos_syscall::process::getuid().as_raw();
        let pid = std::process::id();
        let roots = Roots {
            groups: at.join("cgroup"),
            users: at.join("users"),
            sessions: at.join("sessions"),
        };
        let scope = roots
            .groups
            .join(format!("user.slice/user-{uid}.slice/session-c1.scope"));
        std::fs::create_dir_all(&scope).expect("a scope");
        std::fs::create_dir_all(&roots.sessions).expect("logind's sessions");
        std::fs::write(scope.join("cgroup.procs"), format!("1\n{pid}\n")).expect("its processes");
        let leader = if leading { pid } else { 1 };
        std::fs::write(
            roots.sessions.join("c1"),
            format!(
                "UID={uid}\nCLASS={class}\nSERVICE={service}\nSCOPE=session-c1.scope\n\
                 LEADER={leader}\nSTATE=active\n"
            ),
        )
        .expect("a record");
        roots
    }

    /// Verifies: REQ-LOGIN-21. Technique: partition. Oracle: specification.
    #[test]
    fn only_an_answer_to_a_secret_prompt_is_kept_for_the_list() {
        // On the list of compromised passwords, as a name could be.
        let listed = SecretString::from("password1234");
        // A name or a code answered in the open: no password, never looked up.
        let visible: Vec<String> = kept(Vec::new(), PromptStyle::Visible, &listed)
            .iter()
            .map(|answer| answer.expose_secret().to_owned())
            .collect();
        assert_eq!(visible, Vec::<String>::new());
        // A secret one is kept, after those before it.
        let first = SecretString::from("first");
        let secrets = kept(vec![first], PromptStyle::Secret, &listed);
        let secrets: Vec<&str> = secrets.iter().map(SecretString::expose_secret).collect();
        assert_eq!(secrets, ["first", "password1234"]);
    }

    /// Verifies: REQ-LOGIN-54. Technique: boundary. Oracle: specification (once a minute,
    /// with how many were passed over since).
    #[test]
    fn a_line_of_a_kind_is_said_once_a_minute_with_how_many_were_not() {
        let hush = Hush::default();
        let start = std::time::Instant::now();
        assert_eq!(hush.heard(start), Some(String::new()));
        // Within the minute: passed over, and counted.
        for second in 1..=3 {
            assert_eq!(
                hush.heard(start + std::time::Duration::from_secs(second)),
                None
            );
        }
        // A minute later: said, with the three passed over.
        let later = start + HUSHED_FOR;
        assert_eq!(
            hush.heard(later).as_deref(),
            Some(" (3 more since the last line)")
        );
        assert_eq!(hush.heard(later + HUSHED_FOR), Some(String::new()));
    }

    /// Verifies: REQ-LOGIN-50. Technique: boundary. Oracle: specification (the longest
    /// frame, its NUL included).
    #[test]
    fn a_frame_is_no_longer_than_the_longest_however_the_reads_fell() {
        use std::io::Write as _;
        // A call padded with spaces, its NUL one byte past the longest. The
        // reads fall where a first short one left them: the read that
        // passes the longest brings the NUL with it.
        let call = br#"{"method":"de.ts13.atomos.Login.Cancel"}"#;
        let short = 100;
        let mut sent = vec![b' '; crate::protocol::LONGEST - short];
        sent[..call.len()].copy_from_slice(call);
        sent.push(0);
        sent.extend_from_slice(&[b' '; CHUNK]);
        let (mut client, daemon) = UnixStream::pair().expect("a pair");
        client.write_all(&sent).expect("sent");
        drop(client);
        let within = atomos_testkit::timeout::Timeout::Answer.duration();
        let mut frames = Frames::of(atomos_cryptography::tls::Uninterrupted::new(
            &daemon, within,
        ));
        frames
            .pending
            .expose_secret_mut()
            .extend_from_slice(&vec![b' '; short]);
        assert!(frames.next().is_none());
        // One byte shorter, the same call is a frame.
        let (mut client, daemon) = UnixStream::pair().expect("a pair");
        client.write_all(&sent[1..]).expect("sent");
        drop(client);
        let mut frames = Frames::of(atomos_cryptography::tls::Uninterrupted::new(
            &daemon, within,
        ));
        frames
            .pending
            .expose_secret_mut()
            .extend_from_slice(&vec![b' '; short]);
        let frame = frames.next().expect("a frame");
        assert_eq!(frame.expose_secret().len(), crate::protocol::LONGEST - 1);
    }

<<<<<<< HEAD
    /// Verifies: REQ-LOGIN-36, REQ-LOGIN-37. Technique: decision-table. Oracle: specification.
||||||| 342d21d3e4d
=======
    /// Roots under `at` in which this test's own process is of the login
    /// screen's unit, `unit`, in its user's session slice.
    fn in_the_greeter_s_unit(at: &Path, unit: &str) -> Roots {
        let uid = atomos_syscall::process::getuid().as_raw();
        let roots = Roots {
            groups: at.join("cgroup"),
            users: at.join("users"),
            sessions: at.join("sessions"),
        };
        let group = roots
            .groups
            .join(atomos_peer::unit::session_group(uid, unit).trim_start_matches('/'));
        std::fs::create_dir_all(&group).expect("a group");
        std::fs::create_dir_all(&roots.sessions).expect("logind's sessions");
        std::fs::write(
            group.join("cgroup.procs"),
            format!("{}\n", std::process::id()),
        )
        .expect("its processes");
        roots
    }

    /// Requirement: the daemon answers root, the login screen by its unit
    /// and the greeter's account, a lock screen as its desktop session's
    /// leader, and nobody else (block greeterunit; decision 0216).
    /// Technique: equivalence partitioning of who connects and where it
    /// runs. Oracle: `docs/desktop/login.md`, "Who is answered".
>>>>>>> 6465ca1304e
    #[test]
    fn the_greeter_s_unit_root_or_a_lock_screen_is_answered_and_nobody_else_is() {
        // This test's own process, at both ends of a socket pair, judged by
        // its pidfd against the groups and sessions written for it.
        let (one, _other) = UnixStream::pair().expect("a pair");
        let uid = atomos_syscall::process::getuid().as_raw();
        let me = |greeter| {
            move || Listed {
                people: Some(vec![Account {
                    person: Person {
                        account: "me".to_owned(),
                        name: "Me".to_owned(),
                    },
                    uid,
                }]),
                greeter,
            }
        };
        let unasked = || -> Listed { panic!("a process no leader asks no database") };
        let at = tempfile::tempdir().expect("a directory");
        let hush = Hush::default();
        // Root, where root is this test's own user: whatever session it is
        // in, or none.
        let roots = sessioned(&at.path().join("0"), "user", "login", false);
        assert_eq!(
            identified(&one, &unasked, (&roots, uid), &hush),
            Caller::Root
        );
        // The greeter: the login screen's unit, as the greeter's account.
        let screen = in_the_greeter_s_unit(&at.path().join("1"), "atomos-greeter.service");
        assert_eq!(
<<<<<<< HEAD
            identified(&one, &me(Some(uid)), (&roots, NO_ROOT), &hush),
||||||| 342d21d3e4d
            identified(&one, &me, Some(uid), (&roots, NO_ROOT), &hush),
=======
            identified(&one, &me, Some(uid), (&screen, NO_ROOT), &hush),
>>>>>>> 6465ca1304e
            Caller::Greeter
        );
        // The same unit, as an account that is no greeter's: the person's
        // own process in it is the person, never the greeter.
        assert_eq!(
<<<<<<< HEAD
            identified(&one, &me(Some(uid)), (&roots, NO_ROOT), &hush),
||||||| 342d21d3e4d
            identified(&one, &me, Some(uid), (&roots, NO_ROOT), &hush),
=======
            identified(&one, &me, None, (&screen, NO_ROOT), &hush),
            Caller::Other
        );
        // The greeter's account in another unit, and as the leader of a
        // greeter's session: its compositor, which spoke for the greeter
        // before, is answered no more.
        let other = in_the_greeter_s_unit(&at.path().join("2"), "atomos-greeter-session.service");
        assert_eq!(
            identified(&one, &me, Some(uid), (&other, NO_ROOT), &hush),
            Caller::Other
        );
        let leader = sessioned(&at.path().join("3"), "greeter", "atomos-greeter", true);
        assert_eq!(
            identified(&one, &me, Some(uid), (&leader, NO_ROOT), &hush),
            Caller::Other
        );
        // A lock screen: a person leading the desktop's session.
        let roots = sessioned(&at.path().join("4"), "user", "atomos-desktop", true);
        assert_eq!(
            identified(&one, &me, None, (&roots, NO_ROOT), &hush),
>>>>>>> 6465ca1304e
            Caller::Session {
                account: "me".to_owned()
            }
        );
        // The greeter's account leading the desktop's session is the
        // greeter's account still: judged by its unit alone.
        assert_eq!(
            identified(&one, &unasked, (&roots, NO_ROOT), &hush),
            Caller::Other
        );
        // A process the desktop's session started -- a role on its own, an
        // input method, an app -- and a session of another PAM service.
        let roots = sessioned(&at.path().join("5"), "user", "atomos-desktop", false);
        assert_eq!(
<<<<<<< HEAD
            identified(&one, &unasked, (&roots, NO_ROOT), &hush),
||||||| 342d21d3e4d
            identified(&one, &me, Some(uid), (&roots, NO_ROOT), &hush),
=======
            identified(&one, &me, None, (&roots, NO_ROOT), &hush),
            Caller::Other
        );
        let roots = sessioned(&at.path().join("6"), "user", "login", true);
        assert_eq!(
            identified(&one, &me, None, (&roots, NO_ROOT), &hush),
>>>>>>> 6465ca1304e
            Caller::Other
        );
        // A session of a class nobody answers; and a descriptor the kernel
        // names nobody by.
        let nowhere = at.path().join("7");
        assert_eq!(
            identified(
                &one,
<<<<<<< HEAD
                &unasked,
||||||| 342d21d3e4d
                &me,
                Some(uid),
=======
                &me,
                None,
>>>>>>> 6465ca1304e
                (&sessioned(&nowhere, "x", "y", true), NO_ROOT),
                &hush
            ),
            Caller::Other
        );
        let file = std::fs::File::open("/dev/null").expect("a file");
        let stream = UnixStream::from(std::os::fd::OwnedFd::from(file));
        assert_eq!(
<<<<<<< HEAD
            identified(&stream, &unasked, (&roots, NO_ROOT), &hush),
||||||| 342d21d3e4d
            identified(&stream, &me, Some(uid), (&roots, NO_ROOT), &hush),
=======
            identified(&stream, &me, Some(uid), (&screen, NO_ROOT), &hush),
>>>>>>> 6465ca1304e
            Caller::Other
        );
    }

    /// Verifies: REQ-LOGIN-36, REQ-LOGIN-41. Technique: partition. Oracle: specification.
    #[test]
    fn the_greeter_s_account_is_found_beside_the_persons() {
        use atomos_user_database::multiplexer::{Multiplexer, Records, user};
        use atomos_user_database::{Database, WITHIN};

        let directory = tempfile::tempdir().expect("a directory");
        let socket = directory.path().join("io.systemd.Multiplexer");
        let mut alice = user("alice", 1000);
        alice["shell"] = "/bin/bash".into();
        let multiplexer = Multiplexer::serving(
            &socket,
            Records {
                // And one systemd's rules refuse, which is left out.
                users: vec![user("atomos-greeter", 990), alice, user("-", 1001)],
                ..Records::default()
            },
        )
        .expect("the multiplexer serving");
        let lookup = Lookup::new(Database::at(socket, WITHIN));
        let listed = lookup.listed();
        assert_eq!(listed.people.as_ref().map(Vec::len), Some(1));
        assert_eq!(listed.greeter, Some(990));
        // The record left out said once: the next listing's line passed
        // over, and counted when the next is said.
        let after = std::time::Instant::now();
        assert_eq!(lookup.listed().people.as_ref().map(Vec::len), Some(1));
        assert_eq!(
            lookup.left_out.heard(after + HUSHED_FOR).as_deref(),
            Some(" (1 more since the last line)")
        );
        // Gone: nobody listed, the greeter's uid kept from the last answer,
        // and the silence said once -- the next said only a minute on,
        // with those passed over.
        drop(multiplexer);
        assert_eq!(
            lookup.listed(),
            Listed {
                people: None,
                greeter: Some(990)
            },
            "a database that does not answer lists nobody"
        );
        // After the first line said: within its minute.
        let now = std::time::Instant::now();
        assert_eq!(lookup.listed().people, None);
        assert_eq!(lookup.hush.heard(now), None);
        assert_eq!(
            lookup.hush.heard(now + HUSHED_FOR).as_deref(),
            Some(" (2 more since the last line)")
        );
    }
}
