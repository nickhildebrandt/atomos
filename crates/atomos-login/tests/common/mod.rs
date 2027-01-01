// SPDX-License-Identifier: Apache-2.0

//! What the daemon's tests share: a bed -- the accounts, a PAM stack of the
//! test's own, the attempts' file and the socket, in a directory of the
//! test's -- with the daemon served on it from a thread, each connection
//! taken for the caller the test names, what it says kept for the test to
//! read by the messages' identities; and a client that speaks Varlink.
//! The machine's TPM and each person's store stand in by the test's own:
//! what was sealed, under which password, kept in memory, every opening
//! counted; and every key handed recorded.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use atomos_cryptography::tpm::Lockout;
use atomos_journal::detail::Detail;
use atomos_journal::{Detailed, Recorded, Recording, Sending};
use atomos_json::Value;
use atomos_login::caller::{self, Caller};
use atomos_login::offline::{OFFLINE, Offline};
use atomos_login::people::Listed;
use atomos_login::places::Places;
use atomos_login::protocol;
use atomos_login::server::{self, Daemon};
use atomos_login::session::Sessions;
use atomos_login::store_key::{self, Hand, Keys, Unhanded};
use atomos_password_policy::blocklist::Blocklist;
use atomos_password_policy::throttle::Throttle;
use atomos_secret::{KEY, Key, SecretBox, SecretString};
use atomos_systemd_client::Error;
use atomos_testkit::timeout::Timeout;
use atomos_user_database::multiplexer::{Multiplexer, Records, user};
use atomos_user_database::{Database, MOST_RECORDS, WITHIN};
use atomos_varlink::message::{self, Message};

/// A bound for PAM's next step that a module held by the test outlasts,
/// so that the daemon gives the transaction up.
pub(crate) const STEP_OUTLASTED: Duration = Duration::from_millis(500);

/// The accounts, as the test's user database answers them: two persons,
/// the greeter's, and root's.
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

/// A module that takes three seconds, longer than a test's daemon waits:
/// for a test that waits for its end by the daemon's count of transactions
/// running.
const SLEEPER: &str = "/bin/sleep 3";

/// A module that takes as long as the test holds it, longer than a test's
/// daemon waits: the shell, its output the bed's named pipe `held`, run as
/// `cat` of the bed's named pipe `go`. Opening a named pipe waits for its
/// other end (fifo(7)), so the module ends only as [`Bed::let_go`] lets it,
/// and `held` is read to its end only as the module has ended.
const HOLDER: &str = "/bin/sh -c [exec cat GO >HELD]";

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

/// The caller a connection is told apart as: the greeter and a person's
/// lock screen as `caller::of` judges the process their rule admitted, by
/// the user database's one record of its user, as the daemon judges them
/// -- the greeter by its account's uid, a person by being one -- root and
/// anybody else as they are. The uid a process runs as is the kernel's,
/// here the test's accounts' (`accounts`).
fn judged(caller: Caller, named: &dyn Fn(u32) -> Listed) -> Caller {
    let (rule, account) = match &caller {
        Caller::Greeter => (caller::GREETER_RULE, caller::GREETER_ACCOUNT),
        Caller::Session { account } => (caller::DESKTOP_RULE, account.as_str()),
        Caller::Root | Caller::Other => return caller,
    };
    let Some(uid) = uid_of(account) else {
        return Caller::Other;
    };
    caller::of(rule, uid, named)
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

/// The TPM as a test stands it in: each store key sealed, with the
/// password that opens it, by the number its file's text names; every
/// opening counted, and every one a wrong password made counted as the
/// TPM's failures, none healed until the test says; locked out, where
/// set.
#[derive(Default)]
pub(crate) struct Sealed {
    kept: Mutex<Vec<(String, [u8; KEY])>>,
    pub(crate) opened: AtomicUsize,
    pub(crate) failures: AtomicU32,
    pub(crate) locked_out: AtomicBool,
    pub(crate) unorderly: AtomicBool,
    pub(crate) unread: AtomicBool,
    /// The file of the tries at the TPM, made a directory as the next
    /// opening is asked: no line of it can be written after.
    pub(crate) in_the_way: Mutex<Option<PathBuf>>,
}

/// The stand-in TPM's dictionary-attack figures, at `counter` failures:
/// the machine's own, as its setup sets them -- 32 failures to its
/// lockout, one healed each quarter of an hour, the lockout's
/// authorization set --, its last start orderly.
pub(crate) fn figures(counter: u32) -> Lockout {
    Lockout {
        counter,
        max_tries: 32,
        interval: Duration::from_mins(15),
        authorization_set: true,
        orderly: true,
    }
}

impl Sealed {
    /// The stand-in TPM, failing as `fault` says of it.
    fn with(fault: Fault) -> Self {
        Self {
            locked_out: AtomicBool::new(fault == Fault::LockedOut),
            unorderly: AtomicBool::new(fault == Fault::Unorderly),
            unread: AtomicBool::new(fault == Fault::Unread),
            ..Self::default()
        }
    }

    /// How often the TPM was asked to open a store key.
    pub(crate) fn openings(&self) -> usize {
        self.opened.load(Ordering::SeqCst)
    }
}

/// How a file another TPM made begins, for the stand-in TPM: the TPM's
/// answer to it is that it is not its own.
pub(crate) const ANOTHER_TPM_S: &str = "another TPM's";

/// The stand-in TPM, shared with the daemon.
pub(crate) struct Sealer(pub Arc<Sealed>);

impl store_key::Sealer for Sealer {
    fn seal(&self, store: &Key, password: &SecretString) -> Result<String, atomos_tpm::Error> {
        let mut sealed = self.0.kept.lock().expect("not poisoned");
        sealed.push((password.expose_secret().to_owned(), *store.expose_secret()));
        Ok(format!("stand-in {}\n", sealed.len() - 1))
    }

    fn open(&self, kept: &str, password: &SecretString) -> Result<Key, atomos_tpm::Error> {
        self.0.opened.fetch_add(1, Ordering::SeqCst);
        if let Some(path) = self.0.in_the_way.lock().expect("not poisoned").take() {
            std::fs::remove_file(&path).expect("the file of the tries");
            std::fs::create_dir(&path).expect("a directory in its way");
            std::fs::write(path.join("in-the-way"), "").expect("written");
        }
        if self.0.locked_out.load(Ordering::SeqCst) {
            return Err(atomos_cryptography::tpm::Error::LockedOut("TPM2_Unseal").into());
        }
        if kept.starts_with(ANOTHER_TPM_S) {
            return Err(atomos_cryptography::tpm::Error::Foreign("TPM2_Load").into());
        }
        let number: usize = kept
            .strip_prefix("stand-in ")
            .and_then(|number| number.trim_end().parse().ok())
            .expect("a stand-in's text");
        let (right, key) = self.0.kept.lock().expect("not poisoned")[number].clone();
        if password.expose_secret() == right {
            Ok(SecretBox::new(Box::new(key)))
        } else {
            self.0.failures.fetch_add(1, Ordering::SeqCst);
            Err(atomos_cryptography::tpm::Error::Unauthorised("TPM2_Unseal").into())
        }
    }

    fn lockout(&self) -> Result<Lockout, atomos_tpm::Error> {
        if self.0.unread.load(Ordering::SeqCst) {
            return Err(atomos_cryptography::tpm::Error::Busy {
                command: "TPM2_GetCapability",
                answer: "it tests itself".to_owned(),
            }
            .into());
        }
        Ok(Lockout {
            orderly: !self.0.unorderly.load(Ordering::SeqCst),
            ..figures(self.0.failures.load(Ordering::SeqCst))
        })
    }

    fn names(&self, naming: &Key) -> Result<String, atomos_tpm::Error> {
        let mut sealed = self.0.kept.lock().expect("not poisoned");
        sealed.push((String::new(), *naming.expose_secret()));
        Ok(format!("{NAMES}{}\n", sealed.len() - 1))
    }

    fn naming(&self, names: &str) -> Result<Key, atomos_tpm::Error> {
        let number: usize = names
            .strip_prefix(NAMES)
            .and_then(|number| number.trim_end().parse().ok())
            .ok_or_else(|| atomos_tpm::Error::NotAPersonsKey(names.to_owned()))?;
        let (_, key) = self.0.kept.lock().expect("not poisoned")[number].clone();
        Ok(SecretBox::new(Box::new(key)))
    }
}

/// How the stand-in TPM's naming key's text begins.
const NAMES: &str = "stand-in names ";

/// Where the persons' records are kept in a bed's directory.
pub(crate) const PERSONS: &str = "persons";

/// Every key handed to a store, by the person's user id; refused, where
/// set.
#[derive(Default)]
pub(crate) struct Handed {
    pub(crate) keys: Mutex<Vec<(u32, [u8; KEY])>>,
    pub(crate) refuse: bool,
}

impl Handed {
    /// The user ids keys were handed for, in order.
    pub(crate) fn uids(&self) -> Vec<u32> {
        self.keys
            .lock()
            .expect("not poisoned")
            .iter()
            .map(|(uid, _)| *uid)
            .collect()
    }

    /// The keys handed, in order.
    pub(crate) fn keys(&self) -> Vec<[u8; KEY]> {
        self.keys
            .lock()
            .expect("not poisoned")
            .iter()
            .map(|(_, key)| *key)
            .collect()
    }
}

/// The stores as a test stands them in, shared with the daemon.
pub(crate) struct Stores(pub Arc<Handed>);

impl Hand for Stores {
    fn hand(&self, uid: u32, key: &Key) -> Result<(), Unhanded> {
        if self.0.refuse {
            return Err(Unhanded::Untaken);
        }
        self.0
            .keys
            .lock()
            .expect("not poisoned")
            .push((uid, *key.expose_secret()));
        Ok(())
    }
}

/// A daemon served for a test.
pub(crate) struct Bed {
    pub(crate) directory: atomos_testkit::shallow::Directory,
    pub(crate) socket: PathBuf,
    pub(crate) callers: Arc<Mutex<VecDeque<Caller>>>,
    pub(crate) started: Arc<Started>,
    pub(crate) sealed: Arc<Sealed>,
    pub(crate) handed: Arc<Handed>,
    pub(crate) daemon: Arc<Daemon>,
    /// The daemon's journal, as the test hears it: each entry as it is
    /// said.
    pub(crate) heard: mpsc::Receiver<Recorded>,
    /// What was heard so far, every entry kept.
    pub(crate) kept: RefCell<Recording>,
    /// The user database the daemon asks, served for as long as the bed
    /// is -- none where the bed is made with a database that does not
    /// answer.
    database: Option<Multiplexer>,
}

/// What a bed is made with.
pub(crate) struct Made {
    /// The stack, in which `CHECKER`, `SLEEPER`, `HOLDER` and `ATTEMPTS`
    /// -- the attempts' file -- stand for theirs.
    pub(crate) stack: &'static str,
    pub(crate) step_within: Duration,
    pub(crate) answer_within: Duration,
    pub(crate) silent_within: Duration,
    pub(crate) refuse: bool,
    pub(crate) attempts_in_missing_directory: bool,
    /// How the user database answers.
    pub(crate) database: Held,
    /// What fails of the store key's way: nothing, by default.
    pub(crate) fault: Fault,
    /// How much the daemon says: normal, as a machine's, or debug, as one
    /// whose image raises its detail (decision 0352).
    pub(crate) detail: Detail,
}

/// How a bed's user database answers.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Held {
    /// With the test's accounts.
    #[default]
    Answers,
    /// Not at all: its socket is where the daemon looks and nothing listens
    /// on it, as on a machine whose `systemd-userdbd` is stopped.
    Silent,
    /// With more users than a listing of it holds
    /// ([`atomos_user_database::MOST_RECORDS`]), so that every listing
    /// fails while each user's record is still answered.
    Overflowing,
}

/// The user database a bed's daemon asks at `socket`, served as `held`
/// says -- none where it is silent.
fn served(socket: &Path, held: Held) -> Option<Multiplexer> {
    let mut records = accounts();
    match held {
        Held::Silent => return None,
        Held::Answers => {}
        Held::Overflowing => {
            records.users.extend((0..MOST_RECORDS).map(|at| {
                user(
                    &format!("u{at}"),
                    100_000 + u32::try_from(at).expect("a uid"),
                )
            }));
        }
    }
    Some(Multiplexer::serving(socket, records).expect("the multiplexer serving"))
}

/// What fails of the store key's way in a bed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Fault {
    /// Nothing.
    #[default]
    None,
    /// The stand-in TPM is in dictionary-attack lockout.
    LockedOut,
    /// The stand-in stores refuse every key.
    StoresRefuse,
    /// The stand-in TPM's last start followed no shutdown.
    Unorderly,
    /// The stand-in TPM's figures cannot be read.
    Unread,
}

impl Default for Made {
    fn default() -> Self {
        Self {
            stack: CHECKED,
            step_within: Timeout::Answer.duration(),
            answer_within: Timeout::Answer.duration(),
            silent_within: Timeout::Answer.duration(),
            refuse: false,
            attempts_in_missing_directory: false,
            database: Held::Answers,
            fault: Fault::None,
            detail: Detail::Normal,
        }
    }
}

/// The PAM stack `stack` in `root`'s own directory of stacks, its
/// programs and the holder's two pipes named in it: the directory.
fn stacked(root: &Path, stack: &str) -> PathBuf {
    let pam = root.join("pam.d");
    std::fs::create_dir(&pam).expect("the stacks");
    for pipe in ["go", "held"] {
        atomos_syscall::fs::mknodat(
            atomos_syscall::fs::CWD,
            root.join(pipe),
            atomos_syscall::fs::FileType::Fifo,
            atomos_syscall::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .expect("the holder's pipe");
    }
    std::fs::write(
        pam.join("atomos-login"),
        stack
            .replace("CHECKER", CHECKER)
            .replace("SLEEPER", SLEEPER)
            .replace(
                "HOLDER",
                &HOLDER
                    .replace("GO", &root.join("go").to_string_lossy())
                    .replace("HELD", &root.join("held").to_string_lossy()),
            )
            .replace("ATTEMPTS", &root.join("attempts").to_string_lossy()),
    )
    .expect("the stack");
    pam
}

impl Bed {
    /// A bed made as `made` says.
    pub(crate) fn new(made: &Made) -> Self {
        let directory =
            atomos_testkit::shallow::directory("login-bed").expect("a directory of the test's own");
        let root = directory.path();
        let database = root.join("userdb/io.systemd.Multiplexer");
        let multiplexer = served(&database, made.database);
        let pam = stacked(root, made.stack);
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
        let sealed = Arc::new(Sealed::with(made.fault));
        let handed = Arc::new(Handed {
            refuse: made.fault == Fault::StoresRefuse,
            ..Handed::default()
        });
        let taken = Arc::clone(&callers);
        // A second descriptor of the daemon's end of each connection, held
        // for as long as the daemon serves: as a child forked in this
        // process -- by `pam_exec` in a transaction of any test's, or by a
        // test that starts a program -- holds every descriptor of it until
        // it executes its program. A connection the daemon ends is then seen
        // ended only by the daemon's shutdown of it, never by its close.
        let held = Mutex::new(Vec::new());
        let (sender, heard) = mpsc::channel::<Recorded>();
        let daemon = Arc::new(Daemon {
            accounts: server::Lookup::new(Database::at(database, WITHIN)),
            confdir: Some(pam),
            throttle: Mutex::new(Throttle::open(&attempts, NOW).0),
            list: Blocklist::common().expect("the common list reads"),
            sessions: Box::new(Shared(Arc::clone(&started))),
            clock: || NOW,
            store_keys: Keys::new(
                root.join(PERSONS),
                Offline::open(&root.join(OFFLINE), NOW).0,
                Box::new(Sealer(Arc::clone(&sealed))),
            ),
            stores: Box::new(Stores(Arc::clone(&handed))),
            answer_within: made.answer_within,
            step_within: made.step_within,
            silent_within: made.silent_within,
            identify: Box::new(move |stream, named| {
                held.lock()
                    .expect("not poisoned")
                    .push(stream.try_clone().expect("a second descriptor"));
                let caller = taken
                    .lock()
                    .expect("not poisoned")
                    .pop_front()
                    .unwrap_or(Caller::Other);
                judged(caller, named)
            }),
            served: Places::new(),
            running: Arc::new(Places::new()),
            journal: Mutex::new(Box::new(Detailed {
                journal: Sending(sender),
                detail: made.detail,
            })),
        });
        let listener = UnixListener::bind(&socket).expect("bound");
        listener.set_nonblocking(true).expect("made not to wait");
        let serving = Arc::clone(&daemon);
        std::thread::spawn(move || server::serve(listener, "socket", &serving));
        Self {
            directory,
            socket,
            callers,
            started,
            sealed,
            handed,
            daemon,
            heard,
            kept: RefCell::default(),
            database: multiplexer,
        }
    }

    /// How many calls the user database has answered so far: none where
    /// it does not answer.
    pub(crate) fn database_calls(&self) -> usize {
        self.database.as_ref().map_or(0, Multiplexer::calls)
    }

    /// What the daemon said so far, each entry whole and in order.
    pub(crate) fn said(&self) -> Recording {
        let mut kept = self.kept.borrow_mut();
        kept.entries.extend(self.heard.try_iter());
        kept.clone()
    }

    /// A connection, as `caller`.
    pub(crate) fn connect(&self, caller: Caller) -> Client {
        Client::over(self.connected(caller))
    }

    /// A connection, as `caller`, by its one descriptor: the stream alone,
    /// its client made of it later ([`Client::over`]).
    pub(crate) fn connected(&self, caller: Caller) -> UnixStream {
        self.callers.lock().expect("not poisoned").push_back(caller);
        UnixStream::connect(&self.socket).expect("connected")
    }

    /// The held module let go and its end waited for: `held` opened, which
    /// waits for the module to have begun, `go` opened and closed, which
    /// ends its `cat`, and `held` read to its end, which comes as the
    /// module's process is gone (pipe(7)) -- so that no module outlives
    /// the test that began it.
    pub(crate) fn let_go(&self) {
        let root = self.directory.path();
        let mut held = std::fs::File::open(root.join("held")).expect("the module begun");
        drop(
            std::fs::OpenOptions::new()
                .write(true)
                .open(root.join("go"))
                .expect("the module let go"),
        );
        let mut said = Vec::new();
        held.read_to_end(&mut said).expect("the module ended");
        assert_eq!(said, b"", "the module says nothing");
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

    /// The file of the tries at the TPM.
    pub(crate) fn offline(&self) -> String {
        std::fs::read_to_string(self.directory.path().join(OFFLINE)).unwrap_or_default()
    }
}

/// A bed's end waits for the programs its stack started: a module's
/// program whose step the daemon gave up on -- the sleeper -- runs on to
/// its own end, a child of the test's process, and the program the test
/// is part of leaves nothing running as it ends. It waits only where the
/// runner says the test runs in its process alone
/// ([`atomos_testkit::sharing::ALONE`]): there every process under the
/// test's process is the test's own. Beside other tests -- an untold
/// `cargo test` -- what is found there may be another test's, which no
/// bed waits for: the program runs on past it. A test that has already
/// failed is not failed again.
impl Drop for Bed {
    fn drop(&mut self) {
        let told = std::env::var(atomos_testkit::sharing::TEST_PROCESS);
        if told.as_deref() != Ok(atomos_testkit::sharing::ALONE) {
            return;
        }
        for process in atomos_testkit::processes::descendants(std::process::id()) {
            let ended =
                atomos_testkit::processes::ended_within(process, Timeout::Answer.duration());
            if !std::thread::panicking() {
                assert_eq!(ended, Ok(true), "the stack's program {process} ends");
            }
        }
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
    /// Over `stream`, connected: its reader's descriptor, the second, taken
    /// now.
    #[expect(
        clippy::disallowed_methods,
        reason = "the test's Varlink client, its replies read by the standard library's read_until, which makes an interrupted read again; a daemon that never answers fails the test at the timeout (CONTRIBUTING.md §5d rule 38)"
    )]
    pub(crate) fn over(stream: UnixStream) -> Self {
        stream
            .set_read_timeout(Some(Timeout::Answer.duration()))
            .expect("a timeout");
        let reader = BufReader::new(stream.try_clone().expect("a second handle"));
        Self { stream, reader }
    }

    /// A second descriptor of the client's end, held past the client: as a
    /// child forked in this process holds one until it executes its
    /// program.
    pub(crate) fn held(&self) -> UnixStream {
        self.stream.try_clone().expect("a second descriptor")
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

impl Drop for Client {
    /// Ended for the daemon at once, as a greeter's connection ends with its
    /// process: shut, not only closed, since a closed connection is ended
    /// for the daemon only once no other descriptor of it is open, and a
    /// child forked in this process -- the test's, which the greeter's is
    /// not -- holds one until it executes its program.
    fn drop(&mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
}
