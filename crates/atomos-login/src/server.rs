// SPDX-License-Identifier: Apache-2.0

//! The daemon's socket, served on the loop of the process's main thread,
//! which its stop signals end (`atomos_serving`): each connection
//! identified once as it is accepted (`caller`), held to the socket's
//! caps, a thread of its own for the greeter's and a lock screen's, and
//! nothing at all for anybody else's -- the connection is closed at once,
//! its place given back as it came, and gets no answer, so that no other
//! process can fill the places the greeter needs. A connection keeps a
//! thread of its own, not a conversation on the loop, because PAM's
//! conversation blocks: a module asks its prompt by a call that returns
//! only with the person's answer, and a step -- `pam_unix`'s helper, its
//! two seconds' delay after a failure -- runs until it returns, so that a
//! transaction has a thread (`authentication`); the connection's thread
//! talks to it a step at a time, each wait bounded, as its calls come.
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
//!
//! What is decided is decided by a core without a socket
//! ([`Conversation`]): a call and the second it came in, the reply out,
//! over the parts the daemon decides with ([`Parts`]) -- PAM's
//! transactions, the throttle, the list of compromised passwords, the
//! store keys and their TPM, the stores, systemd's sessions, the
//! journal. A test and the fuzz target `drive_login` stand in for PAM,
//! the TPM, the stores, systemd and the journal, and decide with the
//! daemon's own throttle, list and store keys. A connection moves bytes
//! alone: its frames read, each call handed to its conversation, each
//! reply written back.

use std::io::Write as _;
use std::num::NonZeroU32;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_journal::entry::Entry;
use atomos_journal::field::{Field, Personal, Technical};
use atomos_journal::message::login::{
    ACCOUNT, CALLER, FAILURES, LOGIN_ATTEMPT_NOT_COUNTED, LOGIN_ATTEMPT_NOT_SETTLED,
    LOGIN_AUTHENTICATED, LOGIN_CONNECTION_NOT_ANSWERED, LOGIN_FAILED_CLOSED, LOGIN_GUESS_FAILED,
    LOGIN_LOCKED_OUT, LOGIN_OFFLINE_TRIES_USED_UP, LOGIN_OFFLINE_TRY_WAITS,
    LOGIN_PASSWORD_COMPROMISED, LOGIN_REFUSED, LOGIN_SESSION_NOT_STARTED, LOGIN_SESSION_STARTED,
    LOGIN_STEP_MISSING, LOGIN_STORE_KEY_HANDED, LOGIN_STORE_KEY_NOT_HANDED,
    LOGIN_STORE_KEY_NOT_OPENED, LOGIN_STORE_KEY_PREVIOUS_WRONG, LOGIN_STORE_KEY_REPLACED,
    LOGIN_STORE_KEY_RESEALED, LOGIN_STORE_KEY_SET_ASIDE, LOGIN_TPM_START_UNORDERLY,
    LOGIN_TRANSACTIONS_FULL, PASSED_OVER, STATUS, WAIT,
};
use atomos_journal::notify::Supervisor;
use atomos_journal::{Journal, Priority};
use atomos_password_policy::blocklist::Blocklist;
use atomos_password_policy::normalisation;
use atomos_password_policy::policy::Policy;
use atomos_password_policy::throttle::{Place, Throttle};
use atomos_peer::Roots;
use atomos_secret::{Key, SecretString};
use atomos_serving::{Caps, Ended, Served, Serving};
use atomos_syscall::net::{Shutdown, shutdown};
use atomos_syscall_process::process::Signal;
use atomos_varlink::framer::SecretFramer;

use crate::authentication::{self, Event, Outcome, Transaction, Transactions};
use crate::caller::{self, Caller};
use crate::offline::{self, SHARE};
use crate::people::{self, Account};
use crate::places::{Held, Places};
use crate::protocol::{
    self, Call, Error, Method, Note, NoteKind, Prompt, PromptStyle, Reply, Step, Unreadable,
};
use crate::session::Sessions;
use crate::store_key::{self, Keys, Opened, Resealed};

/// The places of the socket: the greeter's and lock screens', with room
/// for a restart of either while the old connection closes.
const PLACES: NonZeroU32 = match NonZeroU32::new(8) {
    Some(places) => places,
    None => panic!("a socket has a place"),
};

/// Its places but the last, which is kept for the greeter.
const SHARED: NonZeroU32 = match NonZeroU32::new(PLACES.get() - 1) {
    Some(shared) => shared,
    None => panic!("the greeter's is not the only place"),
};

/// The most connections served at once ([`caps`]).
pub const MOST_CONNECTIONS: usize = PLACES.get() as usize;

/// The socket's caps: every place but the last for any caller answered --
/// of one user's as of all --, and the last past them kept for the greeter
/// ([`serve`]'s reserve): lock screens that hold every other never keep
/// the machine's screen from its greeter.
#[must_use]
pub const fn caps() -> Caps {
    Caps::new(SHARED, PLACES).with_reserve(PLACES.get() - SHARED.get())
}

/// What a person whose password is on the list of compromised passwords is
/// told when it was right (NIST SP 800-63B-4, 3.1.1.2: evidence of
/// compromise, the one reason to change a password).
pub const COMPROMISED: &str = "This password is on the list of passwords known from breaches, \
                               which are guessed first: change it now.";

/// What a person whose password was changed elsewhere is asked: the
/// password before it, which opens their store key (decision 0316 point
/// 4), as often as the one password policy allows; an empty answer says
/// they do not know it.
pub const PREVIOUS: &str = "Your password was changed elsewhere. To keep your passwords and \
                            keys, type the password you had before it -- or leave this \
                            empty if you do not know it:";

/// What a person is told whose answer to [`PREVIOUS`] opened nothing.
pub const PREVIOUS_WRONG: &str = "That is not the password you had before.";

/// What a person who left [`PREVIOUS`] empty is asked, before anything is
/// set aside: an empty answer again sets their passwords and keys aside;
/// the password before, typed, is tried.
pub const NOT_KNOWN: &str = "Without the password you had before, your passwords and keys \
                             stay locked until you open them with your recovery code. Leave \
                             this empty again to go on without them, or type the password you \
                             had before:";

/// What a person is told whose store key was set aside on their word: a
/// new one is made, and the old one stays kept.
pub const SET_ASIDE: &str = "Your passwords and keys are kept locked: open them with your \
                             recovery code in Passwords and Keys. The password you had before, \
                             if you find it again, still opens them.";

/// What a person is told whose store key this machine's TPM says is not
/// its own: set aside, and a new one made.
pub const REPLACED: &str = "This computer's security chip is not the one your passwords and \
                            keys were locked with, so they are kept locked: open them with \
                            your recovery code in Passwords and Keys, and tell whoever looks \
                            after this computer.";

/// What a person is told whose store key did not reach their store.
pub const NOT_HANDED: &str = "Your passwords and keys could not be opened just now: lock the \
                              screen and unlock it to try again.";

/// What a person is told who is let in while the password they had
/// before cannot be tried -- too many wrong passwords at this computer, by
/// them, or by several persons --: what stays shut, and when they are
/// asked again, `seconds` from now at the latest (REQ-SECRETS-79,
/// REQ-VAULT-356: a password the sign-in accepted lets the person in; what
/// waits is their store alone).
#[must_use]
pub fn stays_locked(seconds: u64) -> String {
    format!(
        "Your saved passwords and keys stay locked for now. You are asked for the password you \
         had before {}.",
        when(seconds)
    )
}

/// What a person is told who is let in while the password the sign-in
/// took cannot be tried at their store -- too many wrong passwords at this
/// computer, by them, or by several persons --: what stays shut, and when
/// it opens, `seconds` from now at the latest (REQ-VAULT-356: a password
/// the sign-in accepted lets the person in; what waits is their store
/// alone).
#[must_use]
pub fn opens_later(seconds: u64) -> String {
    format!(
        "Your saved passwords and keys stay locked for now, after too many wrong passwords at \
         this computer. They open {}.",
        when(seconds)
    )
}

/// What a person is told who is let in while their store could not be
/// opened -- the security chip refused it for another cause than a wrong
/// password, or the record could not be read --: what stays shut, and what
/// to do (attack-r46, item 3).
pub const NOT_OPENED: &str = "Your saved passwords and keys could not be opened just now and stay \
                              locked. Lock the screen and unlock it later to try again; if this \
                              stays so, tell whoever looks after this computer.";

/// When a person signs in again for a try `seconds` from now at the latest:
/// in whole minutes, at least one, never the TPM or a count.
fn when(seconds: u64) -> String {
    match seconds.div_ceil(60).max(1) {
        1 => "when you sign in again after a minute".to_owned(),
        minutes => format!("when you sign in again after {minutes} minutes"),
    }
}

/// What the login daemon says at its start of the TPM `keys` weighs every
/// try by, in `daemon`'s journal: a start the TPM's own sign says followed
/// no shutdown -- a power cut, which the TPM counted as one more failure
/// --, as a security event with its figures (attack-r46, item 4;
/// D-20261223-0423-2, detect and warn). Nothing where the start was
/// orderly, or the TPM's figures cannot be read: the first sign-in that
/// needs them says that.
pub fn started(daemon: &Daemon) {
    let Ok(lockout) = daemon.store_keys.lockout() else {
        return;
    };
    if lockout.orderly {
        return;
    }
    let text = format!(
        "the TPM's last start followed no shutdown: it counts {} failures, the machine's gate \
         stands at {} and its lockout at {}",
        lockout.counter,
        offline::gate(&lockout),
        lockout.max_tries
    );
    daemon.record(&Entry::new(
        Priority::Warning,
        &LOGIN_TPM_START_UNORDERLY,
        &text,
    ));
}

/// How the daemon tells who a connection is from.
pub type Identify = dyn Fn(&UnixStream, &[Account], Option<u32>) -> Caller + Send + Sync;

/// What the daemon serves with.
pub struct Daemon {
    /// The accounts file, `/etc/passwd`, read at each connection.
    pub passwd: PathBuf,
    /// How an authentication is begun: PAM's transactions
    /// ([`authentication::Service`]), but in a test.
    pub transactions: Box<dyn Transactions>,
    /// Every account's failed attempts.
    pub throttle: Mutex<Throttle>,
    /// The list of compromised passwords a password that was right is
    /// looked up in: the common one every machine carries, but in a test.
    pub list: Blocklist<'static>,
    /// What starts a session.
    pub sessions: Box<dyn Sessions + Send + Sync>,
    /// The time now, in seconds since the epoch: read once for each call.
    pub clock: fn() -> u64,
    /// Every person's store key, opened and sealed in the authentication
    /// that took their password (decision 0316 point 4).
    pub store_keys: Keys,
    /// How a person's store key reaches their store.
    pub stores: Box<dyn store_key::Hand>,
    /// How long PAM's next step is waited for.
    pub step_within: Duration,
    /// How long a connection may say nothing while an authentication is
    /// under way before it is ended (REQ-LOGIN-49); an idle one is kept.
    pub silent_within: Duration,
    /// Who a connection is.
    pub identify: Box<Identify>,
    /// The connections whose threads serve them now -- held to the
    /// socket's caps ([`caps`]) --, each given back as it ends: counted for
    /// whoever waits for them to end.
    pub served: Places,
    /// The transactions whose threads run now, each given back as its
    /// thread ends.
    pub running: Arc<Places>,
    /// Where what the daemon says goes: the process's journal
    /// (`atomos_journal::Process`), but in a test. Every connection's
    /// thread says through it, one entry at a time.
    pub journal: Mutex<Box<dyn Journal + Send>>,
}

impl Daemon {
    /// Says `entry` in the daemon's journal.
    fn record(&self, entry: &Entry<'_>) {
        self.parts().record(entry);
    }

    /// The parts every conversation of the daemon decides with.
    #[must_use]
    pub fn parts(&self) -> Parts<'_> {
        Parts {
            transactions: self.transactions.as_ref(),
            throttle: &self.throttle,
            list: &self.list,
            sessions: self.sessions.as_ref(),
            store_keys: &self.store_keys,
            stores: self.stores.as_ref(),
            step_within: self.step_within,
            running: &self.running,
            journal: &self.journal,
        }
    }
}

impl std::fmt::Debug for Daemon {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Daemon")
            .field("passwd", &self.passwd)
            .field("transactions", &self.transactions)
            .finish_non_exhaustive()
    }
}

/// What every conversation of the daemon decides with, shared by all of
/// them: how a transaction is begun and how many run, every account's
/// failed attempts, the list of compromised passwords, the persons' store
/// keys and their stores, what starts a session, and where what is
/// decided is said. The daemon's own ([`Daemon::parts`]), or a test's and
/// a fuzz target's, each part of which may stand in for the machine's.
#[derive(Clone, Copy)]
pub struct Parts<'daemon> {
    /// How an authentication is begun.
    pub transactions: &'daemon dyn Transactions,
    /// Every account's failed attempts.
    pub throttle: &'daemon Mutex<Throttle>,
    /// The list of compromised passwords.
    pub list: &'daemon Blocklist<'static>,
    /// What starts a session.
    pub sessions: &'daemon (dyn Sessions + Send + Sync),
    /// Every person's store key.
    pub store_keys: &'daemon Keys,
    /// How a person's store key reaches their store.
    pub stores: &'daemon dyn store_key::Hand,
    /// How long a transaction's next step is waited for.
    pub step_within: Duration,
    /// The transactions running now, at most
    /// [`authentication::MOST_RUNNING`].
    pub running: &'daemon Arc<Places>,
    /// Where what is decided is said.
    pub journal: &'daemon Mutex<Box<dyn Journal + Send>>,
}

impl Parts<'_> {
    /// Says `entry` in the journal.
    fn record(&self, entry: &Entry<'_>) {
        self.journal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .record(entry);
    }
}

impl std::fmt::Debug for Parts<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Parts")
            .field("transactions", &self.transactions)
            .field("store_keys", &self.store_keys)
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
    /// Whether a line may be said at `now`: how many lines were passed
    /// over since the last; `None` where it is passed over itself.
    fn heard(&self, now: Instant) -> Option<u64> {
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
        Some(passed)
    }
}

/// Who `stream`'s process is, as the kernel, the control groups and logind
/// say, judged under `roots` -- the machine's, [`Roots::machine`], but in a
/// test -- by [`caller::rules`] of `root` -- [`caller::ROOT`] but in a
/// test -- and of the login screen's unit, [`caller::greeter_unit`], as
/// `caller::of` reads the verdict (`atomos_peer::Caller::admitted`): the
/// greeter where the user is the greeter's account, `greeter`, and the
/// process is of that unit in the account's session slice. A process that
/// cannot be judged -- of no unit or session answered, not its leader,
/// ended while it was judged, outside the daemon's PID namespace -- is
/// nobody it answers, and why is said in `journal`, as `hush` lets it:
/// once a minute, with how many more were refused.
#[must_use]
pub fn identified(
    stream: &UnixStream,
    people: &[Account],
    greeter: Option<u32>,
    (roots, root): (&Roots, u32),
    hush: &Hush,
    journal: &mut dyn Journal,
) -> Caller {
    let screen = caller::greeter_unit();
    let judged = atomos_peer::Caller::of(stream)
        .and_then(|named| named.admitted(roots, &caller::rules(root, &screen)));
    match judged {
        Ok(judged) => {
            let (rule, uid) = (judged.rule(), judged.user().uid());
            let answered = caller::of(rule, uid, greeter, people);
            if answered == Caller::Other {
                let why = if rule == caller::GREETER_RULE {
                    "runs in the login screen's unit but is not the greeter's account"
                } else {
                    "leads a desktop session but is the greeter's account or no person \
                     of this machine"
                };
                unanswered(hush, journal, &format!("user {uid} {why}"));
            }
            answered
        }
        Err(refusal) => {
            unanswered(hush, journal, &atomos_error::said(&refusal));
            Caller::Other
        }
    }
}

/// What a line says after its text of the `passed` lines of its kind
/// passed over since the last: nothing where there were none.
fn passed_over(passed: u64) -> String {
    if passed > 0 {
        format!(" ({passed} more since the last line)")
    } else {
        String::new()
    }
}

/// A connection not answered, and `why`, said in `journal` as `hush`
/// lets it.
fn unanswered(hush: &Hush, journal: &mut dyn Journal, why: &str) {
    if let Some(passed) = hush.heard(Instant::now()) {
        let text = format!("a connection is not answered: {why}{}", passed_over(passed));
        journal.record(
            &Entry::new(Priority::Info, &LOGIN_CONNECTION_NOT_ANSWERED, &text)
                .with(&[Field::new(PASSED_OVER, &passed)]),
        );
    }
}

/// The persons of `passwd`, and the greeter's account's uid.
fn accounts(passwd: &Path) -> (Vec<Account>, Option<u32>) {
    let text = std::fs::read_to_string(passwd).unwrap_or_default();
    let greeter = atomos_accounts::passwd::entries(&text)
        .find(|entry| entry.name == caller::GREETER_ACCOUNT)
        .map(|entry| entry.uid);
    (people::read(&text), greeter)
}

/// Why the daemon's socket is served no more.
#[derive(Debug, thiserror::Error)]
pub enum Unserved {
    /// The socket could not be made not to wait.
    #[error("the socket could not be made not to wait")]
    Blocking(#[source] std::io::Error),
    /// The loop, or the source of its signals, could not be made: another
    /// thread runs, among the causes.
    #[error("the daemon's loop could not be made")]
    Unmade(#[source] atomos_serving::Error),
    /// The loop, or a source of it, failed.
    #[error("the daemon's loop failed")]
    Loop(#[from] atomos_serving::Error),
    /// The loop ended though no signal asked it to: nothing stops it but
    /// one.
    #[error("the loop ended though no signal asked it to")]
    Ended,
}

/// The connections a daemon serves.
fn served(daemon: &Arc<Daemon>) -> &Places {
    &daemon.served
}

/// A connection of the daemon's socket, ended for its client as it goes:
/// shut both ways, then closed. A close alone ends a connection only once
/// no other descriptor of it is open -- one that a child forked before the
/// close holds until it executes its program, as `pam_exec` forks while
/// other connections are served -- and the client reads on until then; a
/// shutdown is the socket's, every descriptor's. Each way out of [`answer`]
/// goes through its drop: a connection whose caller is answered nothing,
/// one served to its end, and one whose thread could not be made, which
/// the thread's closure owned.
struct Shut(UnixStream);

impl Drop for Shut {
    fn drop(&mut self) {
        // shutdown(2) of a Unix stream socket refuses only a way that is
        // none of its three, and a peer gone already (`ENOTCONN`): either
        // way nothing is left to end.
        let _ = shutdown(&self.0, Shutdown::Both);
    }
}

/// The loop the daemon serves on, which `stop_on`'s signals end -- the
/// daemon's are `SIGTERM` and `SIGINT` --, made while the process runs its
/// one thread, before any other starts: every thread then inherits the
/// mask that blocks them, and the loop alone reads them
/// ([`atomos_serving::Service::new`]).
///
/// # Errors
///
/// [`Unserved::Unmade`]: the loop or its signals' source cannot be made;
/// another thread runs, among the causes.
pub fn service(stop_on: &[Signal]) -> Result<atomos_serving::Service<()>, Unserved> {
    atomos_serving::Service::new(stop_on).map_err(Unserved::Unmade)
}

/// Serves `listener`, called `name` in what is said of it, on `service`'s
/// loop ([`service`]) until one of its stop signals comes -- which one:
/// `supervisor` told the service's states as
/// [`atomos_serving::Service::serve`] tells them: each connection accepted,
/// its caller identified once, held to [`caps`] and handed to [`answer`],
/// as [`atomos_serving::Serving`] holds a socket. A connection whose
/// caller is answered nothing is closed at once, as a closed connection
/// gives back the place it took: nobody else can fill the places the
/// greeter and lock screens need. A failure to accept pauses the socket,
/// as [`atomos_serving::accepting`] has it, and every line the socket says
/// goes to the daemon's journal.
///
/// # Errors
///
/// [`Unserved`]: the loop could not be made or failed, or ended though no
/// signal asked it to.
pub fn serve(
    listener: UnixListener,
    name: &str,
    daemon: &Arc<Daemon>,
    mut service: atomos_serving::Service<()>,
    supervisor: &mut dyn Supervisor,
) -> Result<Signal, Unserved> {
    let identifying = Arc::clone(daemon);
    let socket = Serving::new(listener, name, caps())
        .map_err(Unserved::Blocking)?
        // Who a connection is, judged once: the reserve's rule and the
        // connection's thread read the same verdict.
        .judging(move |stream| {
            let (people, greeter) = accounts(&identifying.passwd);
            let caller = (identifying.identify)(stream, &people, greeter);
            // Nobody is refused here: whom the daemon answers nothing is
            // closed by the callback, as it was said by `identify`.
            Ok::<_, std::convert::Infallible>((caller, people))
        })
        // The last place is the greeter's alone: lock screens that hold
        // every other never keep the machine's screen from its greeter.
        .reserved_for(|_, (caller, _)| *caller == Caller::Greeter);
    let serving = Arc::clone(daemon);
    service
        .handle()
        .insert_source(socket, move |served, (): &mut ()| match served {
            Served::Connection(connection) => answer(connection, &serving),
            Served::Said((priority, message, line)) => serving
                .journal
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .say(priority, message, line),
        })
        .map_err(atomos_serving::Error::from)?;
    match service.serve(&mut (), supervisor, |()| None)? {
        Ended::Signalled(signal) => Ok(signal),
        Ended::Stopped => Err(Unserved::Ended),
    }
}

/// Answers `connection`, accepted from the daemon's socket and held to its
/// caps with its caller and the persons read as it came: served on a
/// thread of its own -- PAM's modules block, and a person's answer is
/// awaited for minutes -- where its caller is answered; closed at once,
/// its place given back, otherwise.
pub fn answer(
    connection: atomos_serving::Connection<(Caller, Vec<Account>)>,
    daemon: &Arc<Daemon>,
) {
    let atomos_serving::Connection {
        stream,
        place,
        judged: (caller, people),
    } = connection;
    let stream = Shut(stream);
    if caller == Caller::Other {
        return;
    }
    // Who is answered, as who is not is: once a connection, at debug,
    // as root's every `verify` is one; the kind of caller a field
    // (decision 0352).
    atomos_journal::debug_to(
        &mut **daemon
            .journal
            .lock()
            .unwrap_or_else(PoisonError::into_inner),
        "atomos-login: a connection is answered",
        || vec![Field::new(CALLER, &Technical(caller.word()))],
    );
    // The connection counted among those served -- its place among the
    // socket's caps is `place` -- and given back when the thread that
    // serves it ends however it ends, or, never made, with the closure
    // that owned it, which shuts the connection too.
    let Some(serving) = Held::take(Arc::clone(daemon), served, usize::MAX) else {
        return;
    };
    let _ = std::thread::Builder::new()
        .name("connection".to_owned())
        .spawn(move || {
            // Read and written by a thread that waits, each wait bounded by
            // the kernel's timeout (`Uninterrupted`): a stream that cannot
            // be made to wait is not served.
            if stream.0.set_nonblocking(false).is_ok() {
                let daemon: &Daemon = serving.holder();
                Connection {
                    daemon,
                    conversation: Conversation::new(daemon.parts(), caller, people),
                }
                .serve(&stream.0);
            }
            // Its place is given back before its end is told: a client
            // that hears its connection end can take the place again.
            drop(place);
            drop(serving);
            drop(stream);
        });
}

/// A connection's framer: its calls read into secret memory, wiped as each
/// goes, a frame refused that is [`protocol::LONGEST`] bytes long or more
/// with its NUL.
fn framer() -> SecretFramer {
    SecretFramer::new(protocol::LONGEST - 1)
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
        authentication: Box<dyn Transaction>,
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
    /// The person's password is right and opens nothing of their store
    /// key: the password before it is asked for, until the person's own
    /// wait stops it, or the person says they do not know it.
    Previous(Asked),
}

/// Which password a try at the TPM that was held would have tried.
#[derive(Debug, Clone, Copy)]
enum Tried {
    /// The one the sign-in took.
    Vetted,
    /// A password before, nothing online vetted.
    Before,
}

/// A person asked for the password before their current one.
struct Asked {
    /// The account.
    account: String,
    /// Its user id.
    uid: u32,
    /// The password that was right, in its normal form: the store key is
    /// sealed anew under it.
    current: SecretString,
    /// What the transaction's modules said, told once this ends.
    notes: Vec<Note>,
    /// Whether the person left the question empty once already: an empty
    /// answer now sets their store key aside.
    confirming: bool,
}

/// Where a conversation's authentication is, by name: what a test and a
/// fuzz target read of it, and whether its connection is held to its
/// silence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// None under way.
    Idle,
    /// Under way: a prompt of PAM's waits for its answer.
    Asking,
    /// The greeter's person is authenticated: their session may start.
    Authenticated,
    /// The password before the person's current one is asked for
    /// ([`PREVIOUS`], or [`NOT_KNOWN`] once it was left empty).
    Previous,
}

/// The daemon's decisions for one caller, as a core without a socket: a
/// call in, at the second it came, and the reply out, each decision said
/// in the journal of its [`Parts`] -- who is authenticated, when a session
/// may start, when the password before is asked for, when a guess at it
/// may reach the TPM and when a store key is set aside. The connection
/// ([`answer`]) moves the calls' bytes to it and the replies' back; the
/// tests and the fuzz target `drive_login` drive this same code, with
/// stand-ins for the parts.
///
/// A conversation is its caller's, judged once as its connection was
/// accepted, and answers one call at a time: a call is answered whole --
/// an answer's failure counted, and taken back or kept -- before the next
/// is read, so that between two calls no failure is pending.
pub struct Conversation<'daemon> {
    /// What it decides with.
    parts: Parts<'daemon>,
    /// Who calls.
    caller: Caller,
    /// The persons of the machine, as they were when it began.
    people: Vec<Account>,
    /// Where its authentication is.
    state: State,
}

impl std::fmt::Debug for Conversation<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Conversation")
            .field("caller", &self.caller)
            .field("phase", &self.phase())
            .finish_non_exhaustive()
    }
}

/// One connection, served: its bytes moved to its conversation and back.
struct Connection<'daemon> {
    /// The daemon: the clock each call is answered at, and how long a
    /// connection may be silent.
    daemon: &'daemon Daemon,
    /// What it decides.
    conversation: Conversation<'daemon>,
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
        let silence = self.daemon.silent_within;
        let mut reader = Uninterrupted::unbounded(stream);
        let mut frames = framer();
        let mut writer = Uninterrupted::new(stream, silence);
        loop {
            let under_way = self.conversation.phase() != Phase::Idle;
            reader.set_deadline(under_way.then(|| Instant::now() + silence));
            // An end, a silence past the timeout, an error and a frame too
            // long all end the connection.
            let Ok(Some(frame)) = frames.next(&mut reader) else {
                break;
            };
            let reply = match protocol::read(frame.expose_secret()) {
                Err(Unreadable::Malformed) => break,
                Err(Unreadable::Refused(failure)) => Some(Reply::Varlink(failure.into_reply())),
                Ok(Call { method, oneway }) => {
                    let reply = self.conversation.answer(method, (self.daemon.clock)());
                    (!oneway).then_some(reply)
                }
            };
            drop(frame);
            // Written from secret memory, and wiped with what the reply
            // held: a reply may say back what the caller sent.
            if let Some(reply) = reply
                && writer
                    .write_all(protocol::write(reply).expose_secret())
                    .is_err()
            {
                break;
            }
        }
    }
}

impl<'daemon> Conversation<'daemon> {
    /// A conversation of `caller`'s, deciding with `parts`, for whom
    /// `people` are the persons of the machine: nothing under way.
    #[must_use]
    pub const fn new(parts: Parts<'daemon>, caller: Caller, people: Vec<Account>) -> Self {
        Self {
            parts,
            caller,
            people,
            state: State::Idle,
        }
    }

    /// Where its authentication is.
    #[must_use]
    pub const fn phase(&self) -> Phase {
        match self.state {
            State::Idle => Phase::Idle,
            State::Asking { .. } => Phase::Asking,
            State::Authenticated { .. } => Phase::Authenticated,
            State::Previous(_) => Phase::Previous,
        }
    }

    /// The reply to `method`, called at `now`, in seconds since the epoch:
    /// the second every decision of the call is made at -- the throttle's
    /// count and wait, a try at the TPM weighed and charged to its person's
    /// line (`crate::offline`), and a store key set aside.
    pub fn answer(&mut self, method: Method, now: u64) -> Reply {
        match method {
            Method::Service(reply) => Reply::Varlink(reply),
            Method::ListPeople => match self.caller {
                Caller::Greeter => Reply::People(
                    self.people
                        .iter()
                        .map(|account| account.person.clone())
                        .collect(),
                ),
                Caller::Session { .. } | Caller::Root | Caller::Other => {
                    Reply::Error(Error::NotPermitted)
                }
            },
            Method::Begin { account } => self.begin(account, now),
            Method::Answer { answer } => self.answered(answer, now),
            Method::Cancel => match std::mem::replace(&mut self.state, State::Idle) {
                State::Idle => Reply::Error(Error::NotAuthenticating),
                State::Asking { .. } | State::Authenticated { .. } | State::Previous(_) => {
                    Reply::Done
                }
            },
            Method::StartSession => self.start(),
        }
    }

    /// The throttle, held.
    fn throttle(&self) -> std::sync::MutexGuard<'daemon, Throttle> {
        self.parts
            .throttle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// A guess at `account`'s password counted at `now` before PAM judges
    /// it, or the reply that refuses it: the account waits, or the guess
    /// could not be counted, and is not made.
    fn counted(&self, account: &str, now: u64) -> Result<(), Reply> {
        // Let go before anything is said: what is said reads the throttle
        // again.
        let place = self.throttle().begin(account, now);
        match place {
            Ok(Place::Taken) => Ok(()),
            Ok(Place::Waits(seconds)) => Err(self.locked_out(account, seconds)),
            Err(unkept) => {
                // A guess that could not be counted is not made.
                self.record(
                    (Priority::Error, &LOGIN_ATTEMPT_NOT_COUNTED),
                    &atomos_error::said(&unkept),
                    account,
                    &[],
                );
                Err(Reply::Error(Error::Unavailable))
            }
        }
    }

    /// The failure counted for `account`'s answer settled: taken back where
    /// it spent no guess, the run ended where it was right.
    fn settle(&self, account: &str, right: bool) {
        // Let go before it is said: what is said reads the throttle again.
        let written = {
            let mut throttle = self.throttle();
            if right {
                throttle.succeeded(account)
            } else {
                throttle.refund(account)
            }
        };
        if let Err(error) = written {
            self.attempt_not_settled(&atomos_error::said(&error), account);
        }
    }

    /// Records `text`, an instance of `message` at its priority, about
    /// `account` in the daemon's journal, from the line that calls it: with
    /// the account, the caller and the failures in a row the throttle holds
    /// for the account now as its fields, and `more` beside them -- what a
    /// reader counts an account's attempts by.
    #[track_caller]
    fn record(
        &self,
        (priority, message): (Priority, &'static atomos_catalogue::Entry),
        text: &str,
        account: &str,
        more: &[Field],
    ) {
        let mut fields = vec![
            Field::new(ACCOUNT, &Personal(account)),
            Field::new(CALLER, &Technical(self.caller.word())),
            Field::new(FAILURES, &self.throttle().failures(account)),
        ];
        fields.extend(more.iter().cloned());
        self.parts
            .record(&Entry::new(priority, message, text).with(&fields));
    }

    /// Who the caller is, for the journal.
    fn who(&self) -> &'static str {
        self.caller.who()
    }

    /// `Begin`, at `now`: the account checked against the caller, the
    /// throttle asked, the transaction begun where fewer than
    /// [`authentication::MOST_RUNNING`] run -- one under way before given
    /// up.
    fn begin(&mut self, account: Option<String>, now: u64) -> Reply {
        let account = match (&self.caller, account) {
            (Caller::Greeter | Caller::Root, Some(account)) => account,
            (Caller::Session { account }, None) => account.clone(),
            (Caller::Session { account: own }, Some(account)) if *own == account => account,
            _ => return Reply::Error(Error::NotPermitted),
        };
        if !self
            .people
            .iter()
            .any(|person| person.person.account == account)
        {
            return Reply::Error(Error::NoSuchPerson { account });
        }
        self.state = State::Idle;
        let waits = self.throttle().waits(&account, now);
        if let Some(seconds) = waits {
            return self.locked_out(&account, seconds);
        }
        // A place among those running, held by the transaction until its
        // end, however long after the conversation gives it up.
        let Some(place) = Held::among(self.parts.running, authentication::MOST_RUNNING) else {
            let text = format!(
                "{} asked to authenticate {account}: {} transactions run already",
                self.who(),
                authentication::MOST_RUNNING
            );
            self.record(
                (Priority::Warning, &LOGIN_TRANSACTIONS_FULL),
                &text,
                &account,
                &[],
            );
            return Reply::Error(Error::Unavailable);
        };
        let authentication = self
            .parts
            .transactions
            .begin(&account, self.caller.account(), place);
        self.after(authentication, account, Following::Begin, now)
    }

    /// The account's next attempt waits `seconds`: said, and the caller
    /// told.
    fn locked_out(&self, account: &str, seconds: u64) -> Reply {
        let text = format!(
            "{} asked to authenticate {account}: locked out for {seconds} s",
            self.who()
        );
        self.record(
            (Priority::Notice, &LOGIN_LOCKED_OUT),
            &text,
            account,
            &[Field::new(WAIT, &seconds)],
        );
        Reply::Error(Error::LockedOut { seconds })
    }

    /// `Answer`, at `now`: the answer in its normal form, its failure
    /// counted against the account, the answer handed to the transaction,
    /// and its next step. Refused for the throttle, the transaction is
    /// given up.
    fn answered(&mut self, answer: SecretString, now: u64) -> Reply {
        let (authentication, account, prompt, secrets) =
            match std::mem::replace(&mut self.state, State::Idle) {
                State::Asking {
                    authentication,
                    account,
                    prompt,
                    secrets,
                } => (authentication, account, prompt, secrets),
                State::Previous(asked) => return self.previous(&answer, asked, now),
                State::Idle | State::Authenticated { .. } => {
                    return Reply::Error(Error::NotAuthenticating);
                }
            };
        let normal = normalisation::normalised(answer.expose_secret());
        drop(answer);
        let secrets = kept(secrets, prompt, &normal);
        if let Err(refused) = self.counted(&account, now) {
            return refused;
        }
        if !authentication.answer(normal) {
            self.settle(&account, false);
            return Reply::Error(Error::Unavailable);
        }
        self.after(authentication, account, Following::Answer { secrets }, now)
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
        authentication: Box<dyn Transaction>,
        account: String,
        follows: Following,
        now: u64,
    ) -> Reply {
        let next = authentication.next(self.parts.step_within);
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
            Ok(Event::Ended { notes, outcome }) => {
                self.ended(account, notes, outcome, &secrets, now)
            }
            Err(silent) => {
                let text = format!(
                    "{} asked to authenticate {account}: {}",
                    self.who(),
                    authentication::silent_said(silent, self.parts.step_within)
                );
                self.record(
                    (Priority::Warning, &LOGIN_STEP_MISSING),
                    &text,
                    &account,
                    &[],
                );
                Reply::Error(Error::Unavailable)
            }
        }
    }

    /// The transaction ended at `now`: said, and the greeter's person
    /// authenticated where it succeeded -- told, where a password it was
    /// given is on the list of compromised passwords, that it is to be
    /// changed.
    fn ended(
        &mut self,
        account: String,
        mut notes: Vec<Note>,
        outcome: Outcome,
        secrets: &[SecretString],
        now: u64,
    ) -> Reply {
        let text = format!(
            "{} asked to authenticate {account}: {}",
            self.who(),
            authentication::said(outcome)
        );
        let (message, status) = match outcome {
            Outcome::Authenticated => (&LOGIN_AUTHENTICATED, None),
            Outcome::Guessed(status) => (&LOGIN_GUESS_FAILED, Some(status.name())),
            Outcome::Refused(status) => (&LOGIN_REFUSED, Some(status.name())),
            Outcome::Unavailable(status) => (&LOGIN_FAILED_CLOSED, Some(status.name())),
        };
        let status: Vec<Field> = status
            .iter()
            .map(|status| Field::new(STATUS, &Technical(status)))
            .collect();
        self.record((Priority::Notice, message), &text, &account, &status);
        match outcome {
            Outcome::Authenticated => {
                if secrets
                    .iter()
                    .any(|secret| Policy::compromised(secret.expose_secret(), self.parts.list))
                {
                    let text = format!(
                        "the password of {account} is on the list of compromised passwords: \
                         it is to be changed"
                    );
                    self.record(
                        (Priority::Warning, &LOGIN_PASSWORD_COMPROMISED),
                        &text,
                        &account,
                        &[],
                    );
                    notes.push(Note {
                        kind: NoteKind::Error,
                        text: COMPROMISED.to_owned(),
                    });
                }
                match self.caller {
                    Caller::Greeter | Caller::Session { .. } => {
                        self.unwrapped(account, notes, secrets, now)
                    }
                    Caller::Root | Caller::Other => Reply::Step(Step {
                        notes,
                        prompt: None,
                    }),
                }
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
        // Taken once; a transaction still asking is left as it is.
        let account = match std::mem::replace(&mut self.state, State::Idle) {
            State::Authenticated { account } => account,
            other => {
                self.state = other;
                return Reply::Error(Error::NotAuthenticated);
            }
        };
        match self.parts.sessions.start(&account) {
            Ok(()) => {
                self.record(
                    (Priority::Notice, &LOGIN_SESSION_STARTED),
                    &format!("the session of {account} is started"),
                    &account,
                    &[],
                );
                Reply::Done
            }
            Err(error) => {
                let text = format!(
                    "the session of {account} could not be started: {}",
                    atomos_error::said(&error)
                );
                self.record(
                    (Priority::Error, &LOGIN_SESSION_NOT_STARTED),
                    &text,
                    &account,
                    &[],
                );
                Reply::Error(Error::SessionFailed)
            }
        }
    }
}

impl Conversation<'_> {
    /// The person's store key opened with the password that was right --
    /// the one answer to a secret prompt, in its normal form -- or made at
    /// their first login (decision 0316 point 4), and handed to their store
    /// before the reply: where it opens nothing, the password before it
    /// asked for. The password is a try at the TPM like any, weighed by the
    /// machine's gate and the person's own wait and charged to their line
    /// before the TPM sees it (`crate::offline`); held, the person is let
    /// in with their store shut and told when it opens. A transaction that
    /// took no secret answer, or more than one, opens nothing: which was
    /// the password is not known. The try is weighed and charged, and
    /// anything set aside is set aside, at `now`.
    fn unwrapped(
        &mut self,
        account: String,
        notes: Vec<Note>,
        secrets: &[SecretString],
        now: u64,
    ) -> Reply {
        let (Some(uid), [password]) = (self.uid(&account), secrets) else {
            let text = format!(
                "the store key of {account} is not opened: its transaction took {} secret \
                 answers, where the one password opens it",
                secrets.len()
            );
            self.store_key_not_opened(Priority::Warning, &text, &account);
            return self.opened(account, None, notes);
        };
        let opened = self.parts.store_keys.opened(uid, &account, password, now);
        self.unsettled();
        match opened {
            Ok(Opened::Key(key)) => self.opened(account, Some((uid, key)), notes),
            Ok(Opened::Changed) => {
                let asked = Asked {
                    account,
                    uid,
                    current: password.clone(),
                    notes,
                    confirming: false,
                };
                // Asked only where the answer can be tried: held, the
                // person is let in, their store shut until a later sign-in.
                match self.parts.store_keys.held(&asked.account, now) {
                    Ok(None) => self.ask_previous(asked, Vec::new()),
                    Ok(Some(held)) => self.held(asked, &held, Tried::Before),
                    Err(error) => self.not_opened(asked.account, asked.notes, &error),
                }
            }
            Ok(Opened::Held(held)) => {
                let asked = Asked {
                    account,
                    uid,
                    current: password.clone(),
                    notes,
                    confirming: false,
                };
                self.held(asked, &held, Tried::Vetted)
            }
            Ok(Opened::Replaced(key, _)) => self.replaced(account, uid, key, notes),
            Err(error) => self.not_opened(account, notes, &error),
        }
    }

    /// Every try at the TPM given back whose line could not be written,
    /// said as a sign-in's verdict that could not be kept is: given back
    /// while the daemon runs, charged again after a restart.
    fn unsettled(&self) {
        for (account, unkept) in self.parts.store_keys.unsettled() {
            self.attempt_not_settled(
                &format!(
                    "a try at the TPM of {account}'s was given back, and its line could not \
                     be written: {}",
                    atomos_error::said(&unkept)
                ),
                &account,
            );
        }
    }

    /// [`PREVIOUS`] asked of `asked`'s person, `told` before it.
    fn ask_previous(&mut self, asked: Asked, told: Vec<Note>) -> Reply {
        let text = if asked.confirming {
            NOT_KNOWN
        } else {
            PREVIOUS
        };
        self.state = State::Previous(asked);
        Reply::Step(Step {
            notes: told,
            prompt: Some(Prompt {
                style: PromptStyle::Secret,
                text: text.to_owned(),
            }),
        })
    }

    /// The answer to [`PREVIOUS`] or [`NOT_KNOWN`]. Empty, it says the
    /// person does not know the password before: asked once more
    /// ([`NOT_KNOWN`]), and empty again, their store key set aside and a
    /// new one made. Otherwise it is a guess at the password before,
    /// charged to the account's own line of tries at the TPM before the TPM
    /// is asked with it (`crate::offline`): the store key opened with it
    /// and sealed anew under `current`; or, where it opens nothing, nothing
    /// changed and the person asked again, the guess counted, until the
    /// person's own wait holds the next. Each guess goes to the TPM only
    /// while the TPM's own count of failures stands below the machine's
    /// gate and the person's wait has run out; where it does not, it is
    /// not tried, and the person is let in with their store shut and told
    /// when they are asked again ([`stays_locked`]): a password the sign-in
    /// accepted lets the person in (REQ-VAULT-356), only the store waits.
    /// Cancelled, nothing is changed, and the person is asked again at
    /// their next login. Each decision is made at `now`.
    fn previous(&mut self, answer: &SecretString, mut asked: Asked, now: u64) -> Reply {
        let previous = normalisation::normalised(answer.expose_secret());
        if previous.expose_secret().is_empty() {
            if !asked.confirming {
                asked.confirming = true;
                return self.ask_previous(asked, Vec::new());
            }
            return self.forgotten(asked, now);
        }
        asked.confirming = false;
        let resealed = self.parts.store_keys.resealed(
            asked.uid,
            &asked.account,
            &previous,
            &asked.current,
            now,
        );
        self.unsettled();
        match resealed {
            Ok(Resealed::Kept(key)) => {
                self.record(
                    (Priority::Notice, &LOGIN_STORE_KEY_RESEALED),
                    &format!(
                        "the store key of {} is sealed anew under its changed password",
                        asked.account
                    ),
                    &asked.account,
                    &[],
                );
                self.opened(asked.account, Some((asked.uid, key)), asked.notes)
            }
            Ok(Resealed::Wrong) => {
                // The guess stays counted.
                self.record(
                    (Priority::Notice, &LOGIN_STORE_KEY_PREVIOUS_WRONG),
                    &format!(
                        "a password given as the one before of {} opened nothing of its store \
                         key: asked again",
                        asked.account
                    ),
                    &asked.account,
                    &[],
                );
                self.ask_previous(
                    asked,
                    vec![Note {
                        kind: NoteKind::Error,
                        text: PREVIOUS_WRONG.to_owned(),
                    }],
                )
            }
            Ok(Resealed::Replaced(key, _)) => {
                self.replaced(asked.account, asked.uid, key, asked.notes)
            }
            Ok(Resealed::Held(held)) => self.held(asked, &held, Tried::Before),
            Err(error) => self.not_opened(asked.account, asked.notes, &error),
        }
    }

    /// `asked`'s person let in while `held` holds every try at the TPM --
    /// their own wait, their share of the TPM's count, or the machine's
    /// gate --: the password `tried` was not tried, said with the wait and,
    /// at the gate, the TPM's figures, and the person told when they are
    /// asked again or when their store opens (REQ-VAULT-356: a person whose
    /// password the sign-in vetted is let in, and only their store waits).
    fn held(&mut self, asked: Asked, held: &offline::Held, tried: Tried) -> Reply {
        let seconds = held.seconds();
        let what = match tried {
            Tried::Vetted => "the password the sign-in took",
            Tried::Before => "the password before",
        };
        let text = match held.machine {
            Some(lockout) => (
                &LOGIN_OFFLINE_TRIES_USED_UP,
                format!(
                    "{what} of {} is not tried at the TPM now: it counts {} failures, at or past \
                     the machine's gate of {}, of {} before its lockout, one healed every {} s, \
                     the next try in {seconds} s at the latest; let in with its store shut",
                    asked.account,
                    lockout.counter,
                    offline::gate(&lockout),
                    lockout.max_tries,
                    lockout.interval.as_secs()
                ),
            ),
            None => (
                &LOGIN_OFFLINE_TRY_WAITS,
                format!(
                    "{what} of {} is not tried at the TPM now: the account waits {seconds} s for \
                     its own wrong tries{}; let in with its store shut",
                    asked.account,
                    if held.share.is_some() {
                        format!(
                            ", {SHARE} of them in the TPM's count and not yet healed, its share"
                        )
                    } else {
                        String::new()
                    }
                ),
            ),
        };
        self.record(
            (Priority::Notice, text.0),
            &text.1,
            &asked.account,
            &[Field::new(WAIT, &seconds)],
        );
        let Asked {
            account, mut notes, ..
        } = asked;
        notes.push(Note {
            kind: NoteKind::Error,
            text: match tried {
                Tried::Vetted => opens_later(seconds),
                Tried::Before => stays_locked(seconds),
            },
        });
        self.opened(account, None, notes)
    }

    /// `asked`'s person said twice that they do not know the password
    /// before: their store key set aside at `now`, never deleted, and a
    /// new one made under the current password.
    fn forgotten(&mut self, asked: Asked, now: u64) -> Reply {
        let Asked {
            account,
            uid,
            current,
            mut notes,
            ..
        } = asked;
        match self.parts.store_keys.forgotten(uid, &current, now) {
            Ok((key, aside)) => {
                // Which file was set aside is the person's, and no entry
                // names it (CONTRIBUTING §12d): whether one was.
                let aside = aside.map_or("no file was there", |_| "the one before is kept aside");
                self.record(
                    (Priority::Warning, &LOGIN_STORE_KEY_SET_ASIDE),
                    &format!(
                        "{account} does not know its password before: {aside}, and a new store \
                         key is made"
                    ),
                    &account,
                    &[],
                );
                notes.push(Note {
                    kind: NoteKind::Information,
                    text: SET_ASIDE.to_owned(),
                });
                self.opened(account, Some((uid, key)), notes)
            }
            Err(error) => self.not_opened(account, notes, &error),
        }
    }

    /// The store key of `account`'s person, `uid`, was another TPM's: set
    /// aside and `key` made -- a security event, said as one, and the
    /// person told.
    fn replaced(&mut self, account: String, uid: u32, key: Key, mut notes: Vec<Note>) -> Reply {
        self.record(
            (Priority::Warning, &LOGIN_STORE_KEY_REPLACED),
            &format!(
                "the store key of {account} was sealed by another TPM: it is kept aside, and a \
                 new store key is made"
            ),
            &account,
            &[],
        );
        notes.push(Note {
            kind: NoteKind::Error,
            text: REPLACED.to_owned(),
        });
        self.opened(account, Some((uid, key)), notes)
    }

    /// The person authenticated, their store key `key` where it was opened
    /// handed to their store before they are told -- where it does not
    /// reach it, they are told so, and their next unlock hands it again --,
    /// and the greeter's person kept for their session's start.
    fn opened(&mut self, account: String, key: Option<(u32, Key)>, mut notes: Vec<Note>) -> Reply {
        if let Some((uid, key)) = key
            && !self.hand(&account, uid, &key)
        {
            notes.push(Note {
                kind: NoteKind::Error,
                text: NOT_HANDED.to_owned(),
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

    /// `key` handed to the store of `account`'s person, `uid`, and said:
    /// whether it reached it.
    fn hand(&self, account: &str, uid: u32, key: &Key) -> bool {
        match self.parts.stores.hand(uid, key) {
            Ok(()) => {
                self.record(
                    (Priority::Notice, &LOGIN_STORE_KEY_HANDED),
                    &format!("the store key of {account} is handed to its store"),
                    account,
                    &[],
                );
                true
            }
            Err(error) => {
                self.record(
                    (Priority::Warning, &LOGIN_STORE_KEY_NOT_HANDED),
                    &format!(
                        "the store key of {account} could not be handed to its store: {}",
                        atomos_error::said(&error)
                    ),
                    account,
                    &[],
                );
                false
            }
        }
    }

    /// `account`'s person let in with their store key neither opened nor
    /// made, for `error`: said, and the person told that their passwords
    /// and keys stay shut (attack-r46, item 3).
    fn not_opened(
        &mut self,
        account: String,
        mut notes: Vec<Note>,
        error: &store_key::Error,
    ) -> Reply {
        self.store_key_not_opened(
            Priority::Error,
            &format!(
                "the store key of {account} could not be opened or made: {}",
                atomos_error::said(error)
            ),
            &account,
        );
        notes.push(Note {
            kind: NoteKind::Error,
            text: NOT_OPENED.to_owned(),
        });
        self.opened(account, None, notes)
    }

    /// That the store key of `account` is not opened, `text` saying why, at
    /// `priority`: the one place this connection says it.
    #[track_caller]
    fn store_key_not_opened(&self, priority: Priority, text: &str, account: &str) {
        self.record((priority, &LOGIN_STORE_KEY_NOT_OPENED), text, account, &[]);
    }

    /// That an attempt's verdict, or a try at the TPM given back, could not
    /// be written to the account's line, `text` saying why: the one place
    /// this connection says it.
    #[track_caller]
    fn attempt_not_settled(&self, text: &str, account: &str) {
        self.record(
            (Priority::Error, &LOGIN_ATTEMPT_NOT_SETTLED),
            text,
            account,
            &[],
        );
    }

    /// The user id of `account`, a person of the machine's.
    fn uid(&self, account: &str) -> Option<u32> {
        self.people
            .iter()
            .find(|person| person.person.account == account)
            .map(|person| person.uid)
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
    use std::collections::VecDeque;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;

    use atomos_journal::message::login::{
        LOGIN_AUTHENTICATED, LOGIN_CONNECTION_NOT_ANSWERED, LOGIN_OFFLINE_TRY_WAITS,
        LOGIN_SESSION_STARTED, LOGIN_STORE_KEY_HANDED, LOGIN_STORE_KEY_PREVIOUS_WRONG,
        LOGIN_STORE_KEY_SET_ASIDE, PASSED_OVER,
    };
    use atomos_journal::{Journal, Priority, Recording};
    use atomos_pam::Status;
    use atomos_password_policy::blocklist::Blocklist;
    use atomos_password_policy::throttle::{FIRST_WAIT, FREE, Throttle};
    use atomos_peer::Roots;
    use atomos_secret::{Key, SecretString};

    use super::{
        Conversation, HUSHED_FOR, Hush, NOT_KNOWN, PREVIOUS, PREVIOUS_WRONG, Parts, Phase,
        SET_ASIDE, Shut, accounts, framer, identified, kept, opens_later, passed_over,
        stays_locked,
    };
    use crate::authentication::{Event, Outcome, Silent, Transaction, Transactions};
    use crate::caller::Caller;
    use crate::offline::{OFFLINE, Offline};
    use crate::people::Account;
    use crate::places::{Held, Places};
    use crate::protocol::{
        Error, Method, Note, NoteKind, Person, Prompt, PromptStyle, Reply, Step,
    };
    use crate::session::Sessions;
    use crate::store_key::tests::StandIn;
    use crate::store_key::{Hand, Keys, Unhanded};

    /// Verifies: REQ-LOGIN-177. Technique: state transition, the
    /// connection dropped while a second descriptor of it stays open, as a
    /// child forked by another thread holds one until its exec. Oracle:
    /// shutdown(2) -- the client reads the end at once; closed alone, its
    /// read would wait for its bound.
    #[test]
    fn a_connection_shut_as_it_goes_is_ended_whatever_else_holds_it() {
        let (client, daemon_side) = UnixStream::pair().expect("a connection");
        let forked = daemon_side.try_clone().expect("a second descriptor");
        drop(Shut(daemon_side));
        let mut reader = atomos_cryptography::tls::Uninterrupted::new(
            &client,
            atomos_testkit::timeout::Timeout::Answer.duration(),
        );
        let mut byte = [0u8; 1];
        assert_eq!(
            std::io::Read::read(&mut reader, &mut byte).expect("the end, read at once"),
            0
        );
        drop(forked);
    }

    /// A user no process runs as, `(uid_t) -1`: root's in the tests that
    /// judge no root.
    const NO_ROOT: u32 = u32::MAX;

    /// Verifies: REQ-SECRETS-79, REQ-VAULT-356. Technique: boundary (no
    /// wait, a second, a minute, one past it). Oracle: the coordinator's
    /// words of 2026-12-30 and D-20261230-0240-6 -- what stays shut and
    /// when the person is asked again, or when their store opens, in whole
    /// minutes rounded up, never the TPM or a count.
    #[test]
    fn a_person_let_in_locked_is_told_when_they_are_asked_again() {
        let told = |seconds| {
            stays_locked(seconds).replace(
                "Your saved passwords and keys stay locked for now. You are asked for the password \
             you had before ",
                "",
            )
        };
        assert_eq!(told(0), "when you sign in again after a minute.");
        assert_eq!(told(1), "when you sign in again after a minute.");
        assert_eq!(told(60), "when you sign in again after a minute.");
        assert_eq!(told(61), "when you sign in again after 2 minutes.");
        assert_eq!(told(900), "when you sign in again after 15 minutes.");
        assert_eq!(
            opens_later(3600),
            "Your saved passwords and keys stay locked for now, after too many wrong passwords at \
             this computer. They open when you sign in again after 60 minutes."
        );
    }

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

    #[test]
    fn a_line_of_a_kind_is_said_once_a_minute_with_how_many_were_not() {
        let hush = Hush::default();
        let start = std::time::Instant::now();
        assert_eq!(hush.heard(start), Some(0));
        // Within the minute: passed over, and counted.
        for second in 1..=3 {
            assert_eq!(
                hush.heard(start + std::time::Duration::from_secs(second)),
                None
            );
        }
        // A minute later: said, with the three passed over.
        let later = start + HUSHED_FOR;
        assert_eq!(hush.heard(later), Some(3));
        assert_eq!(hush.heard(later + HUSHED_FOR), Some(0));
        // As the line says it.
        assert_eq!(passed_over(3), " (3 more since the last line)");
        assert_eq!(passed_over(0), "");
    }

    /// Boundary value analysis on the longest frame (`protocol::LONGEST`,
    /// its NUL counted): a call padded to one byte short of it is a frame;
    /// one padded to it is refused once that many bytes came, its NUL never
    /// read. Oracle: the frame's own length.
    #[test]
    fn a_frame_is_shorter_than_the_longest_and_one_as_long_is_refused() {
        use std::io::Write as _;
        let call = br#"{"method":"de.ts13.atomos.Login.Cancel"}"#;
        let within = atomos_testkit::timeout::Timeout::Answer.duration();
        for (length, taken) in [
            (crate::protocol::LONGEST - 1, true),
            (crate::protocol::LONGEST, false),
        ] {
            let mut sent = vec![b' '; length];
            sent[..call.len()].copy_from_slice(call);
            sent.push(0);
            let (mut client, daemon) = UnixStream::pair().expect("a pair");
            let writing = std::thread::spawn(move || client.write_all(&sent).expect("sent"));
            let mut reader = atomos_cryptography::tls::Uninterrupted::new(&daemon, within);
            let mut frames = framer();
            let frame = frames.next(&mut reader);
            assert_eq!(
                frame
                    .as_ref()
                    .ok()
                    .and_then(Option::as_ref)
                    .map(|frame| frame.expose_secret().len()),
                taken.then_some(length),
                "{length}"
            );
            drop(frame);
            writing.join().expect("written");
        }
    }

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
    #[test]
    fn the_greeter_s_unit_root_or_a_lock_screen_is_answered_and_nobody_else_is() {
        // This test's own process, at both ends of a socket pair, judged by
        // its pidfd against the groups and sessions written for it.
        let (one, _other) = UnixStream::pair().expect("a pair");
        let uid = atomos_syscall::process::getuid().as_raw();
        let me = [Account {
            person: Person {
                account: "me".to_owned(),
                name: "Me".to_owned(),
            },
            uid,
        }];
        let at = tempfile::tempdir().expect("a directory");
        let hush = Hush::default();
        let mut judged = Recording::default();
        // Root, where root is this test's own user: whatever session it is
        // in, or none.
        let roots = sessioned(&at.path().join("0"), "user", "login", false);
        assert_eq!(
            identified(&one, &me, None, (&roots, uid), &hush, &mut judged),
            Caller::Root
        );
        // The greeter: the login screen's unit, as the greeter's account.
        let screen = in_the_greeter_s_unit(&at.path().join("1"), "atomos-greeter.service");
        assert_eq!(
            identified(&one, &me, Some(uid), (&screen, NO_ROOT), &hush, &mut judged),
            Caller::Greeter
        );
        // The same unit, as an account that is no greeter's: the person's
        // own process in it is the person, never the greeter.
        assert_eq!(
            identified(&one, &me, None, (&screen, NO_ROOT), &hush, &mut judged),
            Caller::Other
        );
        // The greeter's account in another unit, and as the leader of a
        // greeter's session: its compositor, which spoke for the greeter
        // before, is answered no more.
        let other = in_the_greeter_s_unit(&at.path().join("2"), "atomos-greeter-session.service");
        assert_eq!(
            identified(&one, &me, Some(uid), (&other, NO_ROOT), &hush, &mut judged),
            Caller::Other
        );
        let leader = sessioned(&at.path().join("3"), "greeter", "atomos-greeter", true);
        assert_eq!(
            identified(&one, &me, Some(uid), (&leader, NO_ROOT), &hush, &mut judged),
            Caller::Other
        );
        // A lock screen: a person leading the desktop's session.
        let roots = sessioned(&at.path().join("4"), "user", "atomos-desktop", true);
        assert_eq!(
            identified(&one, &me, None, (&roots, NO_ROOT), &hush, &mut judged),
            Caller::Session {
                account: "me".to_owned()
            }
        );
        // The greeter's account leading the desktop's session is the
        // greeter's account still: judged by its unit alone.
        assert_eq!(
            identified(&one, &me, Some(uid), (&roots, NO_ROOT), &hush, &mut judged),
            Caller::Other
        );
        // A process the desktop's session started -- a role on its own, an
        // input method, an app -- and a session of another PAM service.
        let roots = sessioned(&at.path().join("5"), "user", "atomos-desktop", false);
        assert_eq!(
            identified(&one, &me, None, (&roots, NO_ROOT), &hush, &mut judged),
            Caller::Other
        );
        let roots = sessioned(&at.path().join("6"), "user", "login", true);
        assert_eq!(
            identified(&one, &me, None, (&roots, NO_ROOT), &hush, &mut judged),
            Caller::Other
        );
        // A session of a class nobody answers; and a descriptor the kernel
        // names nobody by.
        let nowhere = at.path().join("7");
        assert_eq!(
            identified(
                &one,
                &me,
                None,
                (&sessioned(&nowhere, "x", "y", true), NO_ROOT),
                &hush,
                &mut judged
            ),
            Caller::Other
        );
        // Of those that could not be judged -- in no session that may ask --
        // the first is said, and the hush passes over the rest within its
        // minute.
        assert_eq!(
            judged.said(),
            [LOGIN_CONNECTION_NOT_ANSWERED.id],
            "{judged:?}"
        );
        // A descriptor the kernel names nobody by: said, at info, with how
        // many were passed over since -- none, its hush being fresh.
        let file = std::fs::File::open("/dev/null").expect("a file");
        let stream = UnixStream::from(std::os::fd::OwnedFd::from(file));
        let mut journal = Recording::default();
        assert_eq!(
            identified(
                &stream,
                &me,
                Some(uid),
                (&screen, NO_ROOT),
                &Hush::default(),
                &mut journal
            ),
            Caller::Other
        );
        assert_eq!(journal.said(), [LOGIN_CONNECTION_NOT_ANSWERED.id]);
        let said = &journal.entries[0];
        assert_eq!(said.priority, Priority::Info);
        assert_eq!(
            said.fields,
            [(PASSED_OVER.word().to_owned(), "0".to_owned())]
        );
    }

    #[test]
    fn the_greeter_s_account_is_found_beside_the_persons() {
        let directory = tempfile::tempdir().expect("a directory");
        let passwd = directory.path().join("passwd");
        std::fs::write(
            &passwd,
            "atomos-greeter:x:990:990::/nonexistent:/usr/sbin/nologin\n\
             alice:x:1000:1000::/home/alice:/bin/bash\n",
        )
        .expect("written");
        let (people, greeter) = accounts(&passwd);
        assert_eq!(people.len(), 1);
        assert_eq!(greeter, Some(990));
        assert_eq!(accounts(&directory.path().join("none")), (Vec::new(), None));
    }

    /// The steps PAM's stand-in takes, one each time the conversation waits
    /// for one, in the order the test lays them; a transaction with none
    /// left is gone.
    type Script = Arc<Mutex<VecDeque<Result<Event, Silent>>>>;

    /// PAM's transactions, standing in: each takes its steps from the
    /// script, and holds its place among those running while it is.
    #[derive(Debug, Default)]
    struct Scripted(Script);

    /// One of [`Scripted`]'s transactions.
    struct Played {
        /// Its steps.
        script: Script,
        /// Its place among those running, given back as it goes.
        _place: Held<Arc<Places>>,
    }

    impl Transactions for Scripted {
        fn begin(
            &self,
            _account: &str,
            _asker: &str,
            place: Held<Arc<Places>>,
        ) -> Box<dyn Transaction> {
            Box::new(Played {
                script: Arc::clone(&self.0),
                _place: place,
            })
        }
    }

    impl Transaction for Played {
        fn next(&self, _within: Duration) -> Result<Event, Silent> {
            self.script
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop_front()
                .unwrap_or(Err(Silent::Gone))
        }

        fn answer(&self, _answer: SecretString) -> bool {
            true
        }
    }

    /// systemd, standing in: the accounts whose sessions were started.
    #[derive(Debug, Default)]
    struct Started(Mutex<Vec<String>>);

    impl Sessions for Started {
        fn start(&self, account: &str) -> Result<(), atomos_systemd_client::Error> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(account.to_owned());
            Ok(())
        }
    }

    /// The persons' stores, standing in: the user ids handed a key.
    #[derive(Debug, Default)]
    struct Handed(Mutex<Vec<u32>>);

    impl Hand for Handed {
        fn hand(&self, uid: u32, _key: &Key) -> Result<(), Unhanded> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(uid);
            Ok(())
        }
    }

    /// A journal the test reads while a conversation says into it.
    #[derive(Debug, Clone, Default)]
    struct Heard(Arc<Mutex<Recording>>);

    impl Journal for Heard {
        fn record(&mut self, entry: &atomos_journal::entry::Entry<'_>) {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .record(entry);
        }
    }

    /// The parts a conversation of these tests decides with, each a
    /// stand-in but the throttle, the list and the store keys -- the line
    /// of tries at the TPM among them --, which keep their files in a
    /// directory of the test's own.
    struct Bench {
        directory: tempfile::TempDir,
        script: Script,
        transactions: Scripted,
        throttle: Mutex<Throttle>,
        list: Blocklist<'static>,
        started: Started,
        keys: Keys,
        handed: Handed,
        running: Arc<Places>,
        heard: Heard,
        journal: Mutex<Box<dyn Journal + Send>>,
    }

    /// The second every call of these tests is made at.
    const NOW: u64 = 1_767_000_000;

    /// The persons: alice, 1000, and bob, 1001.
    fn persons() -> Vec<Account> {
        ["alice", "bob"]
            .into_iter()
            .zip(1000..)
            .map(|(account, uid)| Account {
                person: Person {
                    account: account.to_owned(),
                    name: account.to_owned(),
                },
                uid,
            })
            .collect()
    }

    impl Bench {
        fn new() -> Self {
            let directory = tempfile::tempdir().expect("a directory");
            let script = Script::default();
            let heard = Heard::default();
            Self {
                throttle: Mutex::new(Throttle::open(&directory.path().join("attempts"), NOW).0),
                keys: Keys::new(
                    directory.path().join("persons"),
                    Offline::open(&directory.path().join(OFFLINE), NOW).0,
                    Box::new(StandIn::default()),
                ),
                directory,
                transactions: Scripted(Arc::clone(&script)),
                script,
                list: Blocklist::common().expect("the common list reads"),
                started: Started::default(),
                handed: Handed::default(),
                running: Arc::new(Places::new()),
                journal: Mutex::new(Box::new(heard.clone())),
                heard,
            }
        }

        fn parts(&self) -> Parts<'_> {
            Parts {
                transactions: &self.transactions,
                throttle: &self.throttle,
                list: &self.list,
                sessions: &self.started,
                store_keys: &self.keys,
                stores: &self.handed,
                step_within: Duration::ZERO,
                running: &self.running,
                journal: &self.journal,
            }
        }

        /// A conversation of `caller`'s.
        fn conversation(&self, caller: Caller) -> Conversation<'_> {
            Conversation::new(self.parts(), caller, persons())
        }

        /// PAM's next steps, in order.
        fn plays(&self, steps: impl IntoIterator<Item = Event>) {
            self.script
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(steps.into_iter().map(Ok));
        }

        /// The failures in a row the throttle holds for `account`.
        fn failures(&self, account: &str) -> u32 {
            self.throttle
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .failures(account)
        }

        /// The tries at the TPM in a row `account`'s line holds, as its
        /// file says them (`crate::offline`).
        fn tries(&self, account: &str) -> u32 {
            Throttle::open_with_ledger(&self.directory.path().join(OFFLINE), NOW)
                .0
                .failures(account)
        }

        /// The names of the messages said, in order.
        fn said(&self) -> Vec<&'static str> {
            self.heard
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .said()
        }

        /// The files set aside among the persons' records.
        fn set_aside(&self) -> usize {
            std::fs::read_dir(self.directory.path().join("persons")).map_or(0, |entries| {
                entries
                    .filter(|entry| {
                        entry.as_ref().is_ok_and(|entry| {
                            entry.file_name().to_string_lossy().contains(".locked-")
                        })
                    })
                    .count()
            })
        }
    }

    /// PAM's stand-in asks for a password.
    fn asked() -> Event {
        Event::Asked {
            notes: Vec::new(),
            prompt: Prompt {
                style: PromptStyle::Secret,
                text: "Password: ".to_owned(),
            },
        }
    }

    /// PAM's stand-in ends as `outcome`.
    fn ended(outcome: Outcome) -> Event {
        Event::Ended {
            notes: Vec::new(),
            outcome,
        }
    }

    /// An answer.
    fn answer(text: &str) -> Method {
        Method::Answer {
            answer: SecretString::from(text),
        }
    }

    /// A `Begin` for `account`, or for the caller's own person.
    fn begin(account: Option<&str>) -> Method {
        Method::Begin {
            account: account.map(str::to_owned),
        }
    }

    /// The step asking `prompt`, a secret one, after `notes`.
    fn asking(notes: Vec<Note>, prompt: &str) -> Reply {
        Reply::Step(Step {
            notes,
            prompt: Some(Prompt {
                style: PromptStyle::Secret,
                text: prompt.to_owned(),
            }),
        })
    }

    /// The step that tells the person they are in, after `notes`.
    fn done(notes: Vec<Note>) -> Reply {
        Reply::Step(Step {
            notes,
            prompt: None,
        })
    }

    /// Verifies: REQ-LOGIN-38, REQ-LOGIN-39. Technique: state transition,
    /// every call in the state `Idle`. Oracle: `docs/desktop/login.md`'s
    /// calls and errors.
    ///
    /// A conversation with nothing under way answers what needs none --
    /// the persons to the greeter alone -- and refuses what needs one; a
    /// lock screen begins for its own person alone, root for any, and a
    /// caller of no kind for none: each refusal leaves it idle and begins
    /// no transaction.
    #[test]
    fn an_idle_conversation_refuses_what_needs_an_authentication() {
        let bench = Bench::new();
        let mut greeter = bench.conversation(Caller::Greeter);
        assert_eq!(greeter.phase(), Phase::Idle);
        assert_eq!(
            greeter.answer(Method::ListPeople, NOW),
            Reply::People(
                persons()
                    .into_iter()
                    .map(|account| account.person)
                    .collect()
            )
        );
        for (method, refusal) in [
            (answer("right"), Error::NotAuthenticating),
            (Method::Cancel, Error::NotAuthenticating),
            (Method::StartSession, Error::NotAuthenticated),
            (begin(None), Error::NotPermitted),
            (
                begin(Some("carol")),
                Error::NoSuchPerson {
                    account: "carol".to_owned(),
                },
            ),
        ] {
            assert_eq!(greeter.answer(method, NOW), Reply::Error(refusal));
            assert_eq!(greeter.phase(), Phase::Idle);
        }
        let mut lock = bench.conversation(Caller::Session {
            account: "alice".to_owned(),
        });
        let mut root = bench.conversation(Caller::Root);
        let mut stranger = bench.conversation(Caller::Other);
        for conversation in [&mut lock, &mut root, &mut stranger] {
            assert_eq!(
                conversation.answer(Method::ListPeople, NOW),
                Reply::Error(Error::NotPermitted)
            );
            assert_eq!(
                conversation.answer(Method::StartSession, NOW),
                Reply::Error(Error::NotPermitted)
            );
        }
        for (conversation, accounts) in [
            (&mut lock, [Some("bob"), Some("carol")]),
            (&mut root, [None, None]),
            (&mut stranger, [Some("alice"), None]),
        ] {
            for account in accounts {
                assert_eq!(
                    conversation.answer(begin(account), NOW),
                    Reply::Error(Error::NotPermitted)
                );
                assert_eq!(conversation.phase(), Phase::Idle);
            }
        }
        assert_eq!(bench.running.taken(), 0, "no transaction begun");
        assert_eq!(bench.said(), Vec::<&str>::new());
    }

    /// Verifies: REQ-LOGIN-51. Technique: error guessing, the core and its
    /// parts printed for a debugger while PAM asks and an answer was
    /// handed on. Oracle: C-SECRET-1 -- nothing that holds a secret is
    /// printed.
    ///
    /// A conversation names its caller and its phase, its parts the seam
    /// and the store keys, and neither the answer typed.
    #[test]
    fn a_conversation_printed_names_its_caller_and_phase_and_no_answer() {
        let bench = Bench::new();
        let mut greeter = bench.conversation(Caller::Greeter);
        bench.plays([asked(), asked()]);
        greeter.answer(begin(Some("alice")), NOW);
        greeter.answer(answer("typed in secret"), NOW);
        let conversation = format!("{greeter:?}");
        assert!(
            conversation.starts_with("Conversation")
                && conversation.contains("Greeter")
                && conversation.contains("Asking"),
            "{conversation}"
        );
        let parts = format!("{:?}", bench.parts());
        assert!(
            parts.starts_with("Parts") && parts.contains("store_keys"),
            "{parts}"
        );
        for printed in [conversation, parts] {
            assert!(!printed.contains("typed in secret"), "{printed}");
        }
    }

    /// Verifies: REQ-LOGIN-14, REQ-LOGIN-40, REQ-LOGIN-46. Technique: state
    /// transition, every call in the state `Asking`. Oracle:
    /// `docs/desktop/login.md`'s calls and errors.
    ///
    /// While PAM asks, an answer is counted against its account before PAM
    /// judges it and stays counted where PAM asks again; no session starts,
    /// and a cancel ends the transaction, its guess spent.
    #[test]
    fn an_asking_conversation_counts_each_answer_and_starts_no_session() {
        let bench = Bench::new();
        let mut greeter = bench.conversation(Caller::Greeter);
        bench.plays([asked(), asked()]);
        assert_eq!(
            greeter.answer(begin(Some("alice")), NOW),
            asking(Vec::new(), "Password: ")
        );
        assert_eq!(greeter.phase(), Phase::Asking);
        assert_eq!(bench.running.taken(), 1);
        assert_eq!(
            greeter.answer(Method::StartSession, NOW),
            Reply::Error(Error::NotAuthenticated)
        );
        assert_eq!(greeter.phase(), Phase::Asking, "left as it was");
        assert_eq!(
            greeter.answer(answer("one"), NOW),
            asking(Vec::new(), "Password: ")
        );
        assert_eq!(
            bench.failures("alice"),
            1,
            "counted, and kept while PAM asks"
        );
        assert_eq!(greeter.answer(Method::Cancel, NOW), Reply::Done);
        assert_eq!(greeter.phase(), Phase::Idle);
        assert_eq!(bench.failures("alice"), 1, "a cancel spends the guess");
        assert_eq!(bench.running.taken(), 0, "the transaction gone with it");
        assert_eq!(
            *bench
                .started
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            Vec::<String>::new()
        );
    }

    /// Verifies: REQ-LOGIN-40, REQ-LOGIN-39, REQ-SECRETS-79. Technique:
    /// state transition, every call in the state `Authenticated`. Oracle:
    /// `docs/desktop/login.md`'s calls and errors.
    ///
    /// The greeter's person authenticated: their run of failures ended,
    /// their store key handed to their store, and their session started
    /// once; a lock screen's person and root's are told they are right and
    /// start nothing.
    #[test]
    fn an_authenticated_greeter_starts_that_persons_session_once() {
        let bench = Bench::new();
        let mut greeter = bench.conversation(Caller::Greeter);
        bench.plays([asked(), ended(Outcome::Guessed(Status::AUTH_ERR))]);
        greeter.answer(begin(Some("alice")), NOW);
        assert_eq!(
            greeter.answer(answer("wrong"), NOW),
            Reply::Error(Error::AuthenticationFailed { notes: Vec::new() })
        );
        assert_eq!(bench.failures("alice"), 1);
        bench.plays([asked(), ended(Outcome::Authenticated)]);
        greeter.answer(begin(Some("alice")), NOW);
        assert_eq!(greeter.answer(answer("right"), NOW), done(Vec::new()));
        assert_eq!(greeter.phase(), Phase::Authenticated);
        assert_eq!(bench.failures("alice"), 0, "the run ended");
        assert_eq!(
            *bench
                .handed
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            [1000]
        );
        assert_eq!(greeter.answer(Method::StartSession, NOW), Reply::Done);
        assert_eq!(
            *bench
                .started
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            ["alice"]
        );
        assert_eq!(greeter.phase(), Phase::Idle);
        assert_eq!(
            greeter.answer(Method::StartSession, NOW),
            Reply::Error(Error::NotAuthenticated),
            "once"
        );
        // A lock screen's person and root's: right, and nothing to start.
        for caller in [
            Caller::Session {
                account: "bob".to_owned(),
            },
            Caller::Root,
        ] {
            let mut conversation = bench.conversation(caller);
            bench.plays([asked(), ended(Outcome::Authenticated)]);
            conversation.answer(begin(Some("bob")), NOW);
            assert_eq!(conversation.answer(answer("right"), NOW), done(Vec::new()));
            assert_eq!(conversation.phase(), Phase::Idle);
        }
        assert_eq!(
            *bench
                .started
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            ["alice"]
        );
        assert_eq!(
            *bench
                .handed
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            [1000, 1001],
            "the lock screen's person's key handed, root's never"
        );
        assert!(bench.said().contains(&LOGIN_SESSION_STARTED.id));
        assert!(bench.said().contains(&LOGIN_AUTHENTICATED.id));
    }

    /// Verifies: REQ-SECRETS-80, REQ-SECRETS-81, REQ-VAULT-356. Technique:
    /// state transition, every call in the state `Previous`. Oracle:
    /// `docs/desktop/login.md`, the texts [`PREVIOUS`], [`NOT_KNOWN`] and
    /// [`SET_ASIDE`], and `crate::offline`'s line of tries.
    ///
    /// A password changed elsewhere opens nothing: the person is asked for
    /// the one before, and no session starts while they are; left empty
    /// once, they are asked to confirm it, and nothing is set aside; left
    /// empty again, their record is set aside and a new one made. Every
    /// password tried at their record -- the one the sign-in took and each
    /// one before -- is charged to the person's own line of tries at the
    /// TPM, never to the sign-in's: a wrong one before stays charged and is
    /// asked again, nothing changed; typed, the one before opens their
    /// record, sealed anew, and is given back.
    #[test]
    fn a_password_changed_elsewhere_asks_the_one_before_and_sets_nothing_aside_unconfirmed() {
        let bench = Bench::new();
        let mut greeter = bench.conversation(Caller::Greeter);
        let sign_in = |greeter: &mut Conversation<'_>, password: &str| {
            bench.plays([asked(), ended(Outcome::Authenticated)]);
            greeter.answer(begin(Some("alice")), NOW);
            greeter.answer(answer(password), NOW)
        };
        assert_eq!(sign_in(&mut greeter, "before"), done(Vec::new()));
        assert_eq!(sign_in(&mut greeter, "now"), asking(Vec::new(), PREVIOUS));
        assert_eq!(greeter.phase(), Phase::Previous);
        assert_eq!(bench.tries("alice"), 1, "the password the sign-in took");
        assert_eq!(bench.failures("alice"), 0, "the sign-in's run ended");
        assert_eq!(
            greeter.answer(Method::StartSession, NOW),
            Reply::Error(Error::NotAuthenticated)
        );
        assert_eq!(greeter.phase(), Phase::Previous);
        assert_eq!(
            greeter.answer(answer(""), NOW),
            asking(Vec::new(), NOT_KNOWN)
        );
        assert_eq!(bench.set_aside(), 0, "not yet confirmed");
        assert_eq!(bench.tries("alice"), 1, "an empty answer is no guess");
        // A wrong one before: charged, nothing changed, asked again.
        assert_eq!(
            greeter.answer(answer("never"), NOW),
            asking(
                vec![Note {
                    kind: NoteKind::Error,
                    text: PREVIOUS_WRONG.to_owned(),
                }],
                PREVIOUS
            )
        );
        assert_eq!(bench.tries("alice"), 2, "a wrong guess stays charged");
        assert_eq!(bench.failures("alice"), 0, "and never to the sign-in's");
        assert_eq!(bench.set_aside(), 0);
        assert!(bench.said().contains(&LOGIN_STORE_KEY_PREVIOUS_WRONG.id));
        // Typed, the one before: opened, sealed anew, given back.
        assert_eq!(greeter.answer(answer("before"), NOW), done(Vec::new()));
        assert_eq!(greeter.phase(), Phase::Authenticated);
        assert_eq!(bench.tries("alice"), 2, "given back, the wrong ones kept");
        assert_eq!(bench.failures("alice"), 0);
        assert_eq!(greeter.answer(Method::Cancel, NOW), Reply::Done);
        // Changed again, and not known: confirmed, set aside.
        assert_eq!(sign_in(&mut greeter, "again"), asking(Vec::new(), PREVIOUS));
        assert_eq!(
            greeter.answer(answer(""), NOW),
            asking(Vec::new(), NOT_KNOWN)
        );
        assert_eq!(
            greeter.answer(answer(""), NOW),
            done(vec![Note {
                kind: NoteKind::Information,
                text: SET_ASIDE.to_owned(),
            }])
        );
        assert_eq!(bench.set_aside(), 1);
        assert_eq!(greeter.phase(), Phase::Authenticated);
        assert!(bench.said().contains(&LOGIN_STORE_KEY_SET_ASIDE.id));
        assert!(bench.said().contains(&LOGIN_STORE_KEY_HANDED.id));
    }

    /// Verifies: REQ-VAULT-356, REQ-SECRETS-79. Technique: state
    /// transition, boundary (the person's fifth try at the TPM, and the one
    /// after it). Oracle: D-20261230-0240-6 as `crate::offline` lays it --
    /// each try charged to the person's own line, five free, then 30 s --
    /// and the text [`stays_locked`].
    ///
    /// Once the person's own line holds five tries at the TPM, a password
    /// before -- even the right one -- is not tried and not charged: the
    /// person is let in, their store shut and nothing handed to it, and
    /// told when they are asked again.
    #[test]
    fn a_guess_past_the_persons_free_tries_is_held_and_the_person_let_in_locked() {
        let bench = Bench::new();
        let mut greeter = bench.conversation(Caller::Greeter);
        for password in ["before", "now"] {
            bench.plays([asked(), ended(Outcome::Authenticated)]);
            greeter.answer(begin(Some("alice")), NOW);
            greeter.answer(answer(password), NOW);
        }
        assert_eq!(greeter.phase(), Phase::Previous);
        let wrong = asking(
            vec![Note {
                kind: NoteKind::Error,
                text: PREVIOUS_WRONG.to_owned(),
            }],
            PREVIOUS,
        );
        for guess in ["one", "two", "three", "four"] {
            assert_eq!(greeter.answer(answer(guess), NOW), wrong);
        }
        assert_eq!(bench.tries("alice"), FREE);
        assert_eq!(
            greeter.answer(answer("before"), NOW),
            done(vec![Note {
                kind: NoteKind::Error,
                text: stays_locked(FIRST_WAIT),
            }])
        );
        assert_eq!(greeter.phase(), Phase::Authenticated, "let in");
        assert_eq!(bench.tries("alice"), FREE, "not tried, not charged");
        assert_eq!(bench.failures("alice"), 0);
        assert_eq!(
            *bench
                .handed
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            [1000],
            "handed at the first sign-in alone"
        );
        assert!(bench.said().contains(&LOGIN_OFFLINE_TRY_WAITS.id));
    }
}
