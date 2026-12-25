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
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use atomos_dbus::connection::Error;
use atomos_login::caller::Caller;
use atomos_login::protocol;
use atomos_login::server::{self, Daemon};
use atomos_login::session::Sessions;
use atomos_password_policy::blocklist::Blocklist;
use atomos_password_policy::throttle::Throttle;
use atomos_syscall_process::locked::{Locked, opened};
use atomos_testkit::timeout::Timeout;
use atomos_varlink::message::{self, Message};
use serde_json::Value;

/// The accounts: two persons, the greeter's, and a service's.
pub(crate) const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
                          atomos-greeter:x:990:990::/nonexistent:/usr/sbin/nologin\n\
                          bob:x:1001:1001:Bob Example:/home/bob:/bin/bash\n\
                          alice:x:1000:1000:Alice Example:/home/alice:/bin/bash\n";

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
            return Err(Error::Address(atomos_dbus::address::Error::Empty));
        }
        self.0
            .accounts
            .lock()
            .expect("not poisoned")
            .push(account.to_owned());
        Ok(())
    }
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
}

impl Default for Made {
    fn default() -> Self {
        Self {
            stack: CHECKED,
            step_within: Timeout::Answer.duration(),
            answer_within: Timeout::Answer.duration(),
            refuse: false,
            attempts_in_missing_directory: false,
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
        std::fs::write(root.join("passwd"), PASSWD).expect("the accounts");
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
            passwd: root.join("passwd"),
            confdir: Some(pam),
            throttle: Mutex::new(Throttle::open(&attempts, NOW).0),
            list: Blocklist::shipped().expect("the shipped list reads"),
            sessions: Box::new(Shared(Arc::clone(&started))),
            clock: || NOW,
            answer_within: made.answer_within,
            step_within: made.step_within,
            identify: Box::new(move |_, _, _| {
                taken
                    .lock()
                    .expect("not poisoned")
                    .pop_front()
                    .unwrap_or(Caller::Other)
            }),
            served: AtomicUsize::new(0),
            running: Arc::default(),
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
