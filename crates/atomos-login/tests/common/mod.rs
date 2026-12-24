// SPDX-License-Identifier: Apache-2.0

//! What the daemon's tests share: a bed -- the accounts, a PAM stack of the
//! test's own, the attempts' file and the socket, in a directory of the
//! test's -- with the daemon served on it from a thread, each connection
//! taken for the caller the test names, and a module held until the test
//! lets it go; and a client that speaks Varlink.

use std::collections::VecDeque;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use atomos_json::Value;
use atomos_login::caller::{self, Caller};
use atomos_login::people::Listed;
use atomos_login::places::Places;
use atomos_login::protocol;
use atomos_login::server::{self, Daemon};
use atomos_login::session::Sessions;
use atomos_password_policy::blocklist::Blocklist;
use atomos_password_policy::throttle::Throttle;
use atomos_peer::InSession;
use atomos_syscall_process::locked::{Locked, opened};
use atomos_systemd_client::Error;
use atomos_testkit::timeout::Timeout;
use atomos_user_database::multiplexer::{Multiplexer, Records, user};
use atomos_user_database::{Database, WITHIN};
use atomos_varlink::message::{self, Message};

/// The accounts: two persons, the greeter's, and a service's.
fn accounts() -> Records {
    let person = |name: &str, uid: u32, real_name: &str| {
        let mut person = user(name, uid);
        person["realName"] = real_name.into();
        person["shell"] = "/bin/bash".into();
        person
    };
    let mut root = user("root", 0);
    root["shell"] = "/bin/bash".into();
    let mut greeter = user(caller::GREETER_ACCOUNT, 990);
    greeter["shell"] = "/usr/sbin/nologin".into();
    Records {
        users: vec![
            root,
            greeter,
            person("bob", 1001, "Bob Example"),
            person("alice", 1000, "Alice Example"),
        ],
        ..Records::default()
    }
}

/// The checker `pam_exec` runs, given the password on its standard input
/// with `expose_authtok`, and a NUL after it: the shell, told to accept
/// exactly `right`, for any account. A bracketed argument of a PAM stack is
/// one argument, spaces and all (pam.conf(5)); no file is written to run.
const CHECKER: &str = "/bin/sh -c [test \"$(tr -d '\\000')\" = right]";

/// A module that takes three seconds, longer than a test's daemon waits.
const SLEEPER: &str = "/bin/sleep 3";

/// A module held until the test lets it go: `flock(1)` waiting for a
/// shared lock on the bed's file `held` under `root`, which the bed holds
/// alone from its start until [`Bed::release`] or its end. Its return is an
/// event of the test's, never a time: a daemon that waits for its step can
/// only give up first, however loaded the machine, and a module that starts
/// after the release returns at once.
fn held(root: &Path) -> String {
    format!(
        "/usr/bin/flock --shared {} /usr/bin/true",
        root.join("held").display()
    )
}

/// A password on the list of compromised passwords the release ships.
pub(crate) const LISTED: &str = "password1234";

/// The stack that authenticates by the checker's verdict, the checker
/// told to accept [`LISTED`] instead of `right`.
pub(crate) const CHECKED_LISTED: &str = "auth [success=1 default=ignore] pam_exec.so expose_authtok quiet /bin/sh -c [test \"$(tr -d '\\000')\" = password1234]\n\
                           auth requisite pam_deny.so\n\
                           auth required pam_permit.so\n\
                           account required pam_permit.so\n";

/// The stack that authenticates by the checker's verdict.
pub(crate) const CHECKED: &str = "auth [success=1 default=ignore] pam_exec.so expose_authtok quiet CHECKER\n\
                           auth requisite pam_deny.so\n\
                           auth required pam_permit.so\n\
                           account required pam_permit.so\n";

/// The time the daemon's clock says, fixed.
pub(crate) const NOW: u64 = 1_800_000_000;

/// The sessions started, by account; or a refusal, where set.
#[derive(Default)]
pub(crate) struct Started {
    pub(crate) accounts: Mutex<Vec<String>>,
    pub(crate) refuse: bool,
}

/// The sessions started, shared with the daemon.
pub(crate) struct Shared(pub Arc<Started>);

impl Sessions for Shared {
    fn start(&self, account: &str) -> Result<(), Error> {
        if self.0.refuse {
            return Err(Error::AccessDenied {
                text: "refused by the test".to_owned(),
            });
        }
        self.0
            .accounts
            .lock()
            .expect("not poisoned")
            .push(account.to_owned());
        Ok(())
    }
}

/// The caller a connection is told apart as, by the user database's
/// listing, as the daemon judges it: the greeter, a process of the login
/// screen's unit, where the listing names its account's uid
/// (`server::identified`); a person's lock screen as `caller::of` judges
/// the leader of its logind session, by being one of the persons; root and
/// anybody else as they are. The uid a process runs as is the kernel's,
/// here the test's accounts' (`accounts`).
fn judged(caller: Caller, listed: &dyn Fn() -> Listed) -> Caller {
    match &caller {
        Caller::Greeter => {
            let uid = uid_of(caller::GREETER_ACCOUNT);
            if uid.is_some() && listed().greeter == uid {
                caller
            } else {
                Caller::Other
            }
        }
        Caller::Session { account } => {
            let Some(uid) = uid_of(account) else {
                return Caller::Other;
            };
            let found = InSession {
                kind: 0,
                id: "c1".to_owned(),
                leader: true,
                foreground: true,
            };
            caller::of(&found, uid, listed)
        }
        Caller::Root | Caller::Other => caller,
    }
}

/// The uid of `account` among the test's accounts.
fn uid_of(account: &str) -> Option<u32> {
    accounts()
        .users
        .iter()
        .find(|user| user["userName"] == account)
        .and_then(|user| user["uid"].as_u64())
        .and_then(|uid| u32::try_from(uid).ok())
}

/// A daemon served for a test.
pub(crate) struct Bed {
    /// The lock that holds the stack's `HELD` modules, the bed's alone until
    /// it is released or the bed goes -- first, so that no module is held
    /// past the bed.
    held: Mutex<Option<Locked>>,
    pub(crate) directory: tempfile::TempDir,
    pub(crate) socket: PathBuf,
    pub(crate) callers: Arc<Mutex<VecDeque<Caller>>>,
    pub(crate) started: Arc<Started>,
    pub(crate) daemon: Arc<Daemon>,
    /// The user database the daemon asks, served for as long as the bed
    /// is -- none where the bed is made with a database that does not
    /// answer.
    database: Option<Multiplexer>,
}

/// What a bed is made with.
pub(crate) struct Made {
    /// The stack, in which `CHECKER`, `SLEEPER`, `HELD` -- a module the
    /// bed holds, [`held`] -- and `ATTEMPTS` -- the attempts' file -- stand
    /// for theirs.
    pub(crate) stack: &'static str,
    pub(crate) step_within: Duration,
    pub(crate) answer_within: Duration,
    pub(crate) refuse: bool,
    pub(crate) attempts_in_missing_directory: bool,
    /// Whether the user database answers: where not, its socket is where
    /// the daemon looks and nothing listens on it, as on a machine whose
    /// `systemd-userdbd` is stopped.
    pub(crate) database_answers: bool,
}

impl Default for Made {
    fn default() -> Self {
        Self {
            stack: CHECKED,
            step_within: Timeout::Answer.duration(),
            answer_within: Timeout::Answer.duration(),
            refuse: false,
            attempts_in_missing_directory: false,
            database_answers: true,
        }
    }
}

impl Bed {
    /// A bed made as `made` says.
    pub(crate) fn new(made: &Made) -> Self {
        let directory = tempfile::Builder::new()
            .prefix("atomos-login-")
            .tempdir()
            .expect("a directory");
        let root = directory.path();
        let database = root.join("userdb/io.systemd.Multiplexer");
        let multiplexer = made
            .database_answers
            .then(|| Multiplexer::serving(&database, accounts()).expect("the multiplexer serving"));
        let pam = root.join("pam.d");
        std::fs::create_dir(&pam).expect("the stacks");
        // Held before any module can ask for it.
        let holding = Locked::exclusive(opened(&root.join("held"), true).expect("the held file"))
            .expect("the held file locked");
        // Each word replaced while the text holds only the stack's own and
        // the constants': `HELD` before `ATTEMPTS`, whose path is random
        // past the directory's prefix and could hold the word.
        std::fs::write(
            pam.join("atomos-login"),
            made.stack
                .replace("CHECKER", CHECKER)
                .replace("SLEEPER", SLEEPER)
                .replace("HELD", &held(root))
                .replace("ATTEMPTS", &root.join("attempts").to_string_lossy()),
        )
        .expect("the stack");
        let attempts = if made.attempts_in_missing_directory {
            root.join("missing").join("attempts")
        } else {
            root.join("attempts")
        };
        let socket = root.join("socket");
        let callers = Arc::new(Mutex::new(VecDeque::new()));
        let started = Arc::new(Started {
            accounts: Mutex::new(Vec::new()),
            refuse: made.refuse,
        });
        let taken = Arc::clone(&callers);
        let daemon = Arc::new(Daemon {
            accounts: server::Lookup::new(Database::at(database, WITHIN)),
            confdir: Some(pam),
            throttle: Mutex::new(Throttle::open(&attempts, NOW).0),
            list: Blocklist::common().expect("the common list reads"),
            sessions: Box::new(Shared(Arc::clone(&started))),
            clock: || NOW,
            answer_within: made.answer_within,
            step_within: made.step_within,
            identify: Box::new(move |_, listed| {
                let caller = taken
                    .lock()
                    .expect("not poisoned")
                    .pop_front()
                    .unwrap_or(Caller::Other);
                judged(caller, listed)
            }),
            served: Places::new(),
            running: Arc::new(Places::new()),
        });
        let listener = UnixListener::bind(&socket).expect("bound");
        let serving = Arc::clone(&daemon);
        std::thread::spawn(move || server::serve(&listener, &serving));
        Self {
            held: Mutex::new(Some(holding)),
            directory,
            socket,
            callers,
            started,
            daemon,
            database: multiplexer,
        }
    }

    /// Lets the stack's `HELD` modules go: those waiting return, and any
    /// started later returns at once.
    pub(crate) fn release(&self) {
        drop(self.held.lock().expect("not poisoned").take());
    }

    /// A connection, as `caller`.
    pub(crate) fn connect(&self, caller: Caller) -> Client {
        self.callers.lock().expect("not poisoned").push_back(caller);
        Client::connect(&self.socket)
    }

    /// The user database answering again, after a bed made with one that
    /// does not: served at the socket the daemon asks, for as long as the
    /// bed is.
    pub(crate) fn answering(&mut self) {
        assert!(self.database.is_none(), "the database answers already");
        self.database = Some(
            Multiplexer::serving(self.daemon.accounts.database().socket(), accounts())
                .expect("the multiplexer serving"),
        );
    }

    /// The user database silenced, as `systemd-userdbd` stopped silences
    /// it: its socket gone with it, nothing is where the daemon asks.
    pub(crate) fn silenced(&mut self) {
        let database = self.database.take();
        assert!(database.is_some(), "the database answers no more already");
        drop(database);
    }

    /// The attempts' file.
    pub(crate) fn attempts(&self) -> String {
        std::fs::read_to_string(self.directory.path().join("attempts")).unwrap_or_default()
    }
}

/// The frame of a call of the interface's `method` with `parameters`, an
/// object, and the NUL that ends it.
pub(crate) fn frame(method: &str, parameters: &Value) -> Vec<u8> {
    let parameters = parameters.as_object().expect("an object").clone();
    let mut frame =
        message::Call::new(&format!("{}.{method}", protocol::INTERFACE), parameters).json();
    frame.push(0);
    frame
}

/// A Varlink client.
pub(crate) struct Client {
    pub(crate) stream: UnixStream,
    reader: BufReader<UnixStream>,
}

impl Client {
    /// Connected to `socket`.
    #[expect(
        clippy::disallowed_methods,
        reason = "the test's Varlink client, its replies read by the standard library's read_until, which makes an interrupted read again; a daemon that never answers fails the test at the timeout (CONTRIBUTING.md §5d rule 38)"
    )]
    pub(crate) fn connect(socket: &Path) -> Self {
        let stream = UnixStream::connect(socket).expect("connected");
        stream
            .set_read_timeout(Some(Timeout::Answer.duration()))
            .expect("a timeout");
        let reader = BufReader::new(stream.try_clone().expect("a second handle"));
        Self { stream, reader }
    }

    /// This client, each reply waited for up to `within` rather than
    /// [`Timeout::Answer`]: past a daemon's bound that is itself as long.
    #[expect(
        clippy::disallowed_methods,
        reason = "the test's Varlink client, its replies read by the standard library's read_until, which makes an interrupted read again; a daemon that never answers fails the test at the timeout (CONTRIBUTING.md §5d rule 38)"
    )]
    pub(crate) fn waiting(self, within: Timeout) -> Self {
        self.stream
            .set_read_timeout(Some(within.duration()))
            .expect("a timeout");
        self
    }

    /// Writes `bytes` as they are.
    pub(crate) fn send(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).expect("written");
    }

    /// The next reply; `None` where the daemon closed the connection.
    pub(crate) fn reply(&mut self) -> Option<Result<Value, (String, Value)>> {
        let mut frame = Vec::new();
        // A daemon that closed with what it did not read is a reset.
        match self.reader.read_until(0, &mut frame) {
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => return None,
            read => read.expect("read"),
        };
        if frame.pop() != Some(0) {
            return None;
        }
        match message::read(&frame).expect("a message") {
            Message::Reply(reply) => {
                let parameters = Value::Object(reply.parameters);
                Some(
                    reply
                        .error
                        .map_or(Ok(parameters.clone()), |error| Err((error, parameters))),
                )
            }
            Message::Call(call) => panic!("a call came back: {call:?}"),
        }
    }

    /// Calls `method` of the interface with `parameters`.
    pub(crate) fn call(
        &mut self,
        method: &str,
        parameters: &Value,
    ) -> Result<Value, (String, Value)> {
        self.send(&frame(method, parameters));
        self.reply().expect("answered")
    }

    /// The error a call is answered with, by its name.
    pub(crate) fn refused(&mut self, method: &str, parameters: &Value) -> String {
        match self.call(method, parameters) {
            Err((error, _)) => error,
            Ok(answer) => panic!("{method} answered {answer}"),
        }
    }
}
