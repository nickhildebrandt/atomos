// SPDX-License-Identifier: GPL-3.0-or-later

//! What the greeter's tests play: the login daemon on the other end of a
//! socket pair, as the test scripts it ([`Peer`]), with the greeter shown
//! beside it ([`Rig`]); the real daemon on a socket of the test's own with a
//! PAM stack of the test's own ([`Daemon`]); logind on the display's private
//! bus ([`Logind`]); and the journal, recorded ([`Said`]).

use std::cell::{Cell, RefCell};
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::rc::Rc;
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use adw::prelude::*;
use atomos_cryptography::tpm::Lockout;
use atomos_desktop_testkit::wait::{followed, until_undrained};
use atomos_greeter::greeter::Greeter;
use atomos_greeter::program;
use atomos_greeter::window::{Journal, Window};
use atomos_greeter_model::conversation::Finish;
use atomos_journal::{Recorded, Recording};
use atomos_json::{Value, json};
use atomos_login::caller::Caller;
use atomos_login::offline::{OFFLINE, Offline};
use atomos_login::places::Places;
use atomos_login::server::{self, Daemon as Served};
use atomos_login::session::Sessions;
use atomos_login::store_key::{self, Hand, Keys, Unhanded};
use atomos_password_policy::blocklist::Blocklist;
use atomos_password_policy::throttle::Throttle;
use atomos_secret::{KEY, Key, SecretBox, SecretString};
use atomos_testkit::own_time::Within;
use atomos_testkit::timeout::Timeout;
use atomos_user_database::multiplexer::{Multiplexer, Records, user};
use atomos_user_database::{Database, WITHIN};
use atomos_varlink::message::{self, Message};

use crate::{drained, until};

/// The interface's name, before each method's and each error's.
pub(crate) const INTERFACE: &str = "de.ts13.atomos.Login";

/// What the journal was told, in order: each entry with the message of the
/// catalogue it is an instance of, by which the tests read it (decision
/// 0256).
#[derive(Clone, Default)]
pub(crate) struct Said(Rc<RefCell<Recording>>);

impl Said {
    /// The journal that records here.
    pub(crate) fn journal(&self) -> Journal {
        self.0.clone()
    }

    /// Every entry said.
    pub(crate) fn entries(&self) -> Vec<Recorded> {
        self.0.borrow().entries.clone()
    }

    /// The names of the messages said, in order.
    pub(crate) fn said(&self) -> Vec<&'static str> {
        self.0.borrow().said()
    }

    /// Whether an entry of `message` said names `datum`.
    pub(crate) fn holds(&self, message: &atomos_catalogue::Entry, datum: &str) -> bool {
        self.0
            .borrow()
            .of(message)
            .iter()
            .any(|entry| entry.text.contains(datum))
    }
}

/// The login daemon, played by the test on the other end of the greeter's
/// connection: what the greeter writes is read here a call at a time,
/// while the main loop runs, and what the test answers is written back.
pub(crate) struct Peer {
    stream: Option<UnixStream>,
    buffer: Vec<u8>,
}

impl Peer {
    /// The daemon's end, and the greeter's.
    pub(crate) fn pair() -> (Self, UnixStream) {
        let (ours, theirs) =
            UnixStream::pair().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        ours.set_nonblocking(true)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        (
            Self {
                stream: Some(ours),
                buffer: Vec::new(),
            },
            theirs,
        )
    }

    fn stream(&self) -> &UnixStream {
        self.stream
            .as_ref()
            .unwrap_or_else(|| panic!("the daemon's end is closed"))
    }

    /// The next whole frame the greeter wrote, read while the main loop
    /// runs; `None` where the greeter closed its end first. The wait is
    /// woken by the daemon's end turning readable, watched by a source of
    /// the main context, and dispatches nothing after the frame: what the
    /// test reads next is the greeter as it was when it wrote it.
    fn frame(&mut self) -> Option<Vec<u8>> {
        let _readable = Readable::watching(self.stream());
        let pulled = RefCell::new(Pulled::Pending);
        let peer = RefCell::new(self);
        until_undrained("the greeter's call", || {
            if matches!(*pulled.borrow(), Pulled::Pending) {
                let next = peer.borrow_mut().pulled();
                *pulled.borrow_mut() = next;
            }
            !matches!(*pulled.borrow(), Pulled::Pending)
        });
        match pulled.into_inner() {
            Pulled::Frame(frame) => Some(frame),
            Pulled::Ended => None,
            Pulled::Pending => panic!("the wait ended on neither a frame nor the end"),
        }
    }

    /// What has come on the daemon's end, read as far as it is there.
    fn pulled(&mut self) -> Pulled {
        loop {
            if let Some(end) = self.buffer.iter().position(|byte| *byte == 0) {
                let frame: Vec<u8> = self.buffer.drain(..=end).collect();
                return Pulled::Frame(frame[..end].to_vec());
            }
            let mut chunk = vec![0_u8; 65536];
            match self.stream().read(&mut chunk) {
                Ok(0) => return Pulled::Ended,
                Ok(read) => self.buffer.extend_from_slice(&chunk[..read]),
                Err(error) if error.kind() == ErrorKind::WouldBlock => return Pulled::Pending,
                Err(error) => panic!("{}", atomos_error::said(&error)),
            }
        }
    }

    /// The next call the greeter made: its method without the
    /// interface's name, and its parameters.
    #[track_caller]
    pub(crate) fn called(&mut self) -> (String, Value) {
        let frame = self
            .frame()
            .unwrap_or_else(|| panic!("the greeter closed its connection"));
        let Ok(Message::Call(call)) = message::read(&frame) else {
            panic!(
                "the greeter wrote no call: {}",
                String::from_utf8_lossy(&frame)
            );
        };
        assert!(
            !call.oneway && !call.more && !call.upgrade,
            "a plain call: {call:?}"
        );
        let method = call
            .method
            .strip_prefix(INTERFACE)
            .and_then(|method| method.strip_prefix('.'))
            .unwrap_or_else(|| panic!("a method of the interface: {}", call.method))
            .to_owned();
        (method, Value::Object(call.parameters))
    }

    /// Holds the next call to `method` with `parameters`.
    #[track_caller]
    pub(crate) fn expect(&mut self, method: &str, parameters: &Value) {
        assert_eq!(self.called(), (method.to_owned(), parameters.clone()));
    }

    /// Whether the greeter wrote nothing more once the main loop settled.
    pub(crate) fn quiet(&mut self) -> bool {
        drained();
        let mut chunk = [0_u8; 4096];
        match self.stream().read(&mut chunk) {
            Ok(read) => {
                self.buffer.extend_from_slice(&chunk[..read]);
                self.buffer.is_empty()
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => self.buffer.is_empty(),
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
    }

    /// Writes `bytes` as they are.
    pub(crate) fn send(&mut self, bytes: &[u8]) {
        self.stream()
            .write_all(bytes)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    /// Writes the reply `parameters`, an object.
    pub(crate) fn reply(&mut self, parameters: &Value) {
        let mut frame = atomos_json::to_vec(&json!({ "parameters": parameters }))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        frame.push(0);
        self.send(&frame);
    }

    /// Writes the error `name` of the interface with `parameters`.
    pub(crate) fn refuse(&mut self, name: &str, parameters: &Value) {
        let mut frame = atomos_json::to_vec(
            &json!({ "error": format!("{INTERFACE}.{name}"), "parameters": parameters }),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        frame.push(0);
        self.send(&frame);
    }

    /// The daemon's end closed: the daemon ended.
    pub(crate) fn close(&mut self) {
        self.stream = None;
    }
}

/// What has come on the daemon's end, as far as it is read.
enum Pulled {
    /// The next frame is still to come.
    Pending,
    /// The next whole frame, without its NUL.
    Frame(Vec<u8>),
    /// The greeter closed its end first.
    Ended,
}

/// A socket watched on the main context: a source dispatched while it is
/// readable -- or ended, which poll(2) reports whatever is asked -- which
/// wakes a wait for what comes on it. Removed when it is dropped, also
/// where the wait fails.
struct Readable(Option<glib::SourceId>);

impl Readable {
    /// `socket` watched.
    fn watching(socket: &UnixStream) -> Self {
        Self(Some(glib_unix::unix_fd_add_local(
            socket.as_raw_fd(),
            glib::IOCondition::IN,
            |_, _| glib::ControlFlow::Continue,
        )))
    }
}

impl Drop for Readable {
    fn drop(&mut self) {
        if let Some(source) = self.0.take() {
            source.remove();
        }
    }
}

/// A step: `notes` and the prompt, where there is one.
pub(crate) fn step(notes: &Value, prompt: Option<(&str, &str)>) -> Value {
    let mut step = json!({ "notes": notes });
    if let Some((style, text)) = prompt {
        step["prompt"] = json!({ "style": style, "text": text });
    }
    json!({ "step": step })
}

/// PAM's password prompt, as `pam_unix` and `pam_exec` ask it.
pub(crate) fn password() -> Value {
    step(&json!([]), Some(("secret", "Password: ")))
}

/// The people the daemon lists in the scripted tests: in the daemon's
/// order, which is not the screen's.
pub(crate) fn people() -> Value {
    json!([
        {"account": "bob", "name": ""},
        {"account": "alice", "name": "Alice Example"},
    ])
}

/// The greeter's look, given once.
pub(crate) fn styled() {
    static STYLED: Once = Once::new();
    STYLED.call_once(program::styled);
}

/// A clock that always says Tuesday, 22 December 2026, 09:41.
pub(crate) fn fixed_clock() -> atomos_greeter::clock::Now {
    Rc::new(|| glib::DateTime::from_utc(2026, 12, 22, 9, 41, 0.0).ok())
}

/// The greeter in its window, speaking to a daemon the test plays.
pub(crate) struct Rig {
    pub(crate) window: Window,
    /// Held: the window reaches it only weakly.
    pub(crate) greeter: Greeter,
    pub(crate) peer: Peer,
    pub(crate) said: Said,
    pub(crate) finished: Rc<RefCell<Vec<Finish>>>,
}

impl Rig {
    /// The greeter started, its daemon given an answer's timeout to reply.
    pub(crate) fn new() -> Self {
        Self::within(Timeout::Answer.duration())
    }

    /// The greeter started, waiting `within` for each reply.
    pub(crate) fn within(within: Duration) -> Self {
        let (peer, stream) = Peer::pair();
        Self::on(peer, stream, within)
    }

    /// The greeter started on `stream`, `peer` its daemon.
    pub(crate) fn on(peer: Peer, stream: UnixStream, within: Duration) -> Self {
        Self::shown(peer, stream, within, None)
    }

    /// The greeter started, its daemon given an answer's timeout to reply,
    /// its window shown on `display` rather than the harness's.
    pub(crate) fn on_display(display: &gtk::gdk::Display) -> Self {
        let (peer, stream) = Peer::pair();
        Self::shown(peer, stream, Timeout::Answer.duration(), Some(display))
    }

    /// The greeter started on `stream`, `peer` its daemon, its window on
    /// `display` where one is named.
    fn shown(
        peer: Peer,
        stream: UnixStream,
        within: Duration,
        display: Option<&gtk::gdk::Display>,
    ) -> Self {
        styled();
        let window = Window::new();
        if let Some(display) = display {
            window.set_display(display);
        }
        window.follow_clock(fixed_clock());
        let said = Said::default();
        let finished: Rc<RefCell<Vec<Finish>>> = Rc::default();
        let told = finished.clone();
        let greeter = Greeter::new(&window, stream, within, said.journal(), move |finish| {
            told.borrow_mut().push(finish);
        });
        assert_eq!(format!("{greeter:?}"), "Greeter { .. }");
        window.present();
        greeter.start();
        Self {
            window,
            greeter,
            peer,
            said,
            finished,
        }
    }

    /// The greeter started, and the people of [`people`] listed.
    pub(crate) fn listed() -> Self {
        let mut rig = Self::new();
        rig.list(&people());
        rig
    }

    /// `people` given as the list's.
    pub(crate) fn list(&mut self, people: &Value) {
        self.peer.expect("ListPeople", &json!({}));
        self.peer.reply(&json!({ "people": people }));
        until("the list is shown", || {
            self.window.page().as_deref() != Some("loading")
        });
    }

    /// The person of the list's row `index` chosen, as Enter on it chooses.
    pub(crate) fn choose(&self, index: i32) {
        let row = self
            .window
            .people_list()
            .row_at_index(index)
            .unwrap_or_else(|| panic!("a row {index}"));
        row.emit_activate();
        drained();
    }

    /// Alice chosen and asked for her password.
    pub(crate) fn asked() -> Self {
        let mut rig = Self::listed();
        rig.choose(0);
        rig.peer.expect("Begin", &json!({"account": "alice"}));
        rig.peer.reply(&password());
        rig.until_open();
        rig
    }

    /// Whether an entry is shown open.
    pub(crate) fn is_open(&self) -> bool {
        self.window
            .prompt()
            .shown_entry()
            .is_some_and(|entry| entry.is_sensitive())
    }

    /// Waits until an entry is shown open.
    #[track_caller]
    pub(crate) fn until_open(&self) {
        until("an entry opens", || self.is_open());
    }

    /// `text` typed into the entry shown, and Enter pressed in it.
    pub(crate) fn answer(&self, text: &str) {
        self.type_in(text);
        self.enter();
    }

    /// `text` typed into the entry shown.
    pub(crate) fn type_in(&self, text: &str) {
        let entry = self
            .window
            .prompt()
            .shown_entry()
            .and_downcast::<gtk::Editable>()
            .unwrap_or_else(|| panic!("an entry is shown"));
        entry.set_text(text);
    }

    /// Enter pressed in the entry shown.
    pub(crate) fn enter(&self) {
        let shown = self
            .window
            .prompt()
            .shown_entry()
            .unwrap_or_else(|| panic!("an entry is shown"));
        shown.emit_by_name::<()>("activate", &[]);
        drained();
    }

    /// Escape pressed: the shortcut's action.
    pub(crate) fn escape(&self) {
        WidgetExt::activate_action(&self.window, "greeter.back", None)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        drained();
    }

    /// The message line's text.
    pub(crate) fn message(&self) -> String {
        self.window.prompt().message_label().label().to_string()
    }

    /// Whether the message line shows a warning.
    pub(crate) fn warned(&self) -> bool {
        self.window
            .prompt()
            .message_label()
            .has_css_class("login-dialog-message-warning")
    }

    /// What both entries hold as GTK has it -- the password entry's text
    /// as its mask, of as many characters.
    pub(crate) fn typed(&self) -> String {
        let prompt = self.window.prompt();
        format!(
            "{}{}",
            prompt.password_entry().text(),
            prompt.visible_entry().text()
        )
    }

    /// Waits until the window shows `page`.
    #[track_caller]
    pub(crate) fn until_page(&self, page: &str) {
        until(&format!("the page {page}"), || {
            self.window.page().as_deref() == Some(page)
        });
    }

    /// Waits until the greeter ends as `finish`.
    #[track_caller]
    pub(crate) fn until_finished(&self, finish: Finish) {
        until(&format!("the greeter's end {finish:?}"), || {
            self.finished.borrow().contains(&finish)
        });
        assert_eq!(*self.finished.borrow(), vec![finish], "told once");
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.window.destroy();
        drained();
    }
}

/// The accounts the real daemon finds in the user database: two persons,
/// the greeter's, root -- as systemd's multiplexer answers them (decision
/// 0317).
fn accounts() -> Records {
    let account = |name: &str, uid: u32, real_name: &str, shell: &str| {
        let mut record = user(name, uid);
        if !real_name.is_empty() {
            record["realName"] = real_name.into();
        }
        record["shell"] = shell.into();
        record
    };
    Records {
        users: vec![
            account("root", 0, "root", "/bin/bash"),
            account("atomos-greeter", 990, "", "/usr/sbin/nologin"),
            account("bob", 1001, "Bob Example", "/bin/bash"),
            account("alice", 1000, "Alice Example", "/bin/bash"),
        ],
        ..Records::default()
    }
}

/// A stack that authenticates by a checker's verdict: `pam_exec` runs the
/// shell with the password on its standard input and a NUL after it, told
/// to accept exactly `right` -- a bracketed argument of a PAM stack is one
/// argument (pam.conf(5)) -- with `before` the lines ahead of it and
/// `after` the lines a success passes through.
pub(crate) fn checked(before: &str, right: &str, after: &str) -> String {
    format!(
        "{before}\
         auth [success=1 default=ignore] pam_exec.so expose_authtok quiet /bin/sh -c [test \"$(tr -d '\\000')\" = {right}]\n\
         auth requisite pam_deny.so\n\
         {after}\
         auth required pam_permit.so\n\
         account required pam_permit.so\n"
    )
}

/// The time the real daemon's clock says, fixed.
pub(crate) const NOW: u64 = 1_800_000_000;

/// The sessions the real daemon started, by account.
#[derive(Default)]
pub(crate) struct Started(pub(crate) Mutex<Vec<String>>);

/// The sessions started, shared with the daemon.
struct Shared(Arc<Started>);

impl Sessions for Shared {
    fn start(&self, account: &str) -> Result<(), atomos_systemd_client::Error> {
        self.0
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(account.to_owned());
        Ok(())
    }
}

/// The real login daemon, served from a thread on a socket in the kit's
/// directory (§5d rule 31), whose path is short wherever it lies, every
/// connection taken for the greeter's.
pub(crate) struct Daemon {
    pub(crate) directory: atomos_testkit::shallow::Directory,
    pub(crate) started: Arc<Started>,
    served: Arc<Served>,
    /// The user database the daemon asks, served for as long as it is.
    database: Multiplexer,
}

/// The TPM as the greeter's tests stand it in: each person's record, and
/// the naming key, kept by the number its file's text names, opened for
/// any password -- the daemon asks it only with a password PAM accepted
/// --, and no failure ever counted.
#[derive(Default)]
struct Sealer(Mutex<Vec<[u8; KEY]>>);

impl store_key::Sealer for Sealer {
    fn seal(&self, store: &Key, _: &SecretString) -> Result<String, atomos_tpm::Error> {
        let mut kept = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        kept.push(*store.expose_secret());
        Ok(format!("stand-in {}\n", kept.len() - 1))
    }

    fn open(&self, kept: &str, _: &SecretString) -> Result<Key, atomos_tpm::Error> {
        let number: usize = kept
            .strip_prefix("stand-in ")
            .and_then(|number| number.trim_end().parse().ok())
            .unwrap_or_else(|| panic!("no stand-in's text: {kept:?}"));
        let key = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)[number];
        Ok(SecretBox::new(Box::new(key)))
    }

    fn names(&self, naming: &Key) -> Result<String, atomos_tpm::Error> {
        self.seal(naming, &SecretString::from(""))
    }

    fn naming(&self, names: &str) -> Result<Key, atomos_tpm::Error> {
        self.open(names, &SecretString::from(""))
    }

    fn lockout(&self) -> Result<Lockout, atomos_tpm::Error> {
        Ok(Lockout {
            counter: 0,
            max_tries: 32,
            interval: Duration::from_mins(15),
            authorization_set: true,
            orderly: true,
        })
    }
}

/// Every person's store as the greeter's tests stand it in: each key
/// taken.
struct Stores;

impl Hand for Stores {
    fn hand(&self, _: u32, _: &Key) -> Result<(), Unhanded> {
        Ok(())
    }
}

impl Drop for Daemon {
    /// The test's directory kept until the daemon is done with it: no
    /// connection served and no transaction running, an answer's timeout
    /// at most -- the greeter, made after the daemon, is gone first. Each
    /// count is waited out on the daemon's word as a place is given back
    /// (`atomos_login::places::Places`), the transactions after the
    /// connections that begin them.
    fn drop(&mut self) {
        // Bounded on the process's own time, which a loaded machine's run
        // queue does not spend (§5d rule 44), looked at after each wait.
        let within = Within::new(Timeout::Answer.duration());
        for places in [&self.served.served, &*self.served.running] {
            while !places.emptied_within(within.bound()) {
                if within.passed() {
                    return;
                }
            }
        }
    }
}

impl Daemon {
    /// The daemon on `stack`, its attempts' file holding `attempts`.
    pub(crate) fn serve(stack: &str, attempts: &str) -> Self {
        let directory = atomos_testkit::shallow::directory("greeter-daemon")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let root = directory.path();
        let write = |path: &std::path::Path, text: &str| {
            std::fs::write(path, text).unwrap_or_else(|error| {
                panic!("{}: {}", path.display(), atomos_error::said(&error))
            });
        };
        let database =
            Multiplexer::serving(&root.join("userdb/io.systemd.Multiplexer"), accounts())
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let pam = root.join("pam.d");
        std::fs::create_dir(&pam).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        write(&pam.join("atomos-login"), stack);
        write(&root.join("attempts"), attempts);
        let started = Arc::new(Started::default());
        let daemon = Arc::new(Served {
            accounts: server::Lookup::new(Database::at(database.socket().to_path_buf(), WITHIN)),
            confdir: Some(pam),
            throttle: Mutex::new(Throttle::open(&root.join("attempts"), NOW).0),
            list: Blocklist::common()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            sessions: Box::new(Shared(Arc::clone(&started))),
            clock: || NOW,
            store_keys: Keys::new(
                root.join("persons"),
                Offline::open(&root.join(OFFLINE), NOW).0,
                Box::new(Sealer::default()),
            ),
            stores: Box::new(Stores),
            answer_within: Timeout::Answer.duration(),
            step_within: Timeout::Answer.duration(),
            silent_within: Timeout::Answer.duration(),
            identify: Box::new(|_, _| Caller::Greeter),
            served: Places::new(),
            running: Arc::new(Places::new()),
            // The process's journal, which the test kit records: what the
            // daemon says is read as the program's own.
            journal: Mutex::new(Box::new(atomos_journal::Process)),
        });
        let listener = UnixListener::bind(root.join("socket"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        listener
            .set_nonblocking(true)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let serving = Arc::clone(&daemon);
        std::thread::spawn(move || server::serve(listener, "socket", &serving));
        Self {
            directory,
            started,
            served: daemon,
            database,
        }
    }

    /// The user database answering the daemon, or failing every lookup
    /// as systemd's multiplexer does with no service behind it
    /// (`ServiceNotAvailable`).
    pub(crate) fn answering(&self, answers: bool) {
        self.database.answer(if answers {
            accounts()
        } else {
            Records {
                failing: Some("io.systemd.UserDatabase.ServiceNotAvailable".to_owned()),
                ..accounts()
            }
        });
    }

    /// How many lookups the daemon asked of the user database.
    pub(crate) fn asked(&self) -> usize {
        self.database.calls()
    }

    /// A connection to it, made as the greeter makes its own.
    pub(crate) fn connect(&self) -> UnixStream {
        atomos_login_client::connection::connected(&self.directory.path().join("socket"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The attempts' file.
    pub(crate) fn attempts(&self) -> String {
        std::fs::read_to_string(self.directory.path().join("attempts")).unwrap_or_default()
    }

    /// The sessions started.
    pub(crate) fn sessions(&self) -> Vec<String> {
        self.started
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// A cable between the greeter and the real daemon, relayed by two
/// threads, whose daemon's end the test cuts as the daemon's process
/// ending cuts it.
pub(crate) struct Relay {
    daemon: UnixStream,
}

impl Relay {
    /// The greeter's end of a cable to `daemon`.
    pub(crate) fn to(daemon: UnixStream) -> (Self, UnixStream) {
        let failed =
            |error: std::io::Error| -> UnixStream { panic!("{}", atomos_error::said(&error)) };
        let (greeter, ours) =
            UnixStream::pair().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // Each direction copied until its source ends; then both ends are
        // shut down, so that the other side reads the end too.
        let copied = |from: UnixStream, to: UnixStream| {
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut &from, &mut &to);
                let _ = to.shutdown(std::net::Shutdown::Both);
                let _ = from.shutdown(std::net::Shutdown::Both);
            });
        };
        copied(
            ours.try_clone().unwrap_or_else(failed),
            daemon.try_clone().unwrap_or_else(failed),
        );
        copied(daemon.try_clone().unwrap_or_else(failed), ours);
        (Self { daemon }, greeter)
    }

    /// The daemon's end shut down.
    pub(crate) fn cut(&self) {
        self.daemon
            .shutdown(std::net::Shutdown::Both)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
}

/// A connection of its own to the run's system bus.
pub(crate) fn connection() -> gio::DBusConnection {
    let address = std::env::var(atomos_testkit::bus::SYSTEM_BUS)
        .unwrap_or_else(|error| panic!("the system bus: {}", atomos_error::said(&error)));
    gio::DBusConnection::for_address_sync(
        &address,
        gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
            | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
        gio::Cancellable::NONE,
    )
    .unwrap_or_else(|error| panic!("the system bus: {}", atomos_error::said(&error)))
}

/// logind's manager, the part the greeter calls.
const MANAGER_XML: &str = r#"<node>
  <interface name="org.freedesktop.login1.Manager">
    <method name="CanPowerOff"><arg type="s" direction="out"/></method>
    <method name="CanReboot"><arg type="s" direction="out"/></method>
    <method name="PowerOff"><arg type="b" direction="in"/></method>
    <method name="Reboot"><arg type="b" direction="in"/></method>
  </interface>
</node>"#;

/// logind, played on the run's system bus: `CanPowerOff` and `CanReboot`
/// answer as the test says, `PowerOff` and `Reboot` are recorded with
/// their argument, or refused.
pub(crate) struct Logind {
    connection: gio::DBusConnection,
    registration: RefCell<Option<gio::RegistrationId>>,
    /// The calls of `PowerOff` and `Reboot`, with their argument.
    pub(crate) done: Rc<RefCell<Vec<(String, bool)>>>,
    /// Whether `PowerOff` and `Reboot` are refused.
    pub(crate) refusing: Rc<Cell<bool>>,
}

impl Logind {
    /// logind, owning its name, answering `CanPowerOff` with `power_off`
    /// and `CanReboot` with `reboot`.
    pub(crate) fn start(power_off: &'static str, reboot: &'static str) -> Self {
        let connection = connection();
        let info = gio::DBusNodeInfo::for_xml(MANAGER_XML)
            .ok()
            .and_then(|node| node.lookup_interface(atomos_greeter::power::MANAGER))
            .unwrap_or_else(|| panic!("logind's interface reads"));
        let done: Rc<RefCell<Vec<(String, bool)>>> = Rc::default();
        let refusing: Rc<Cell<bool>> = Rc::default();
        let recorded = done.clone();
        let refused = refusing.clone();
        let registration = connection
            .register_object(atomos_greeter::power::PATH, &info)
            .method_call(
                move |_, _, _, _, method, parameters, invocation| match method {
                    "CanPowerOff" => invocation.return_value(Some(&(power_off,).to_variant())),
                    "CanReboot" => invocation.return_value(Some(&(reboot,).to_variant())),
                    _ if refused.get() => invocation.return_dbus_error(
                        "org.freedesktop.login1.BlockedByInhibitor",
                        "refused by the test",
                    ),
                    _ => {
                        let (interactive,) = parameters.get::<(bool,)>().unwrap_or_default();
                        recorded.borrow_mut().push((method.to_owned(), interactive));
                        invocation.return_value(None);
                    }
                },
            )
            .build()
            .unwrap_or_else(|error| panic!("logind's object: {}", atomos_error::said(&error)));
        let answer = connection
            .call_sync(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "RequestName",
                Some(&(atomos_greeter::power::LOGIND, 4_u32).to_variant()),
                None,
                gio::DBusCallFlags::NONE,
                -1,
                gio::Cancellable::NONE,
            )
            .unwrap_or_else(|error| panic!("logind's name: {}", atomos_error::said(&error)));
        assert_eq!(answer.get::<(u32,)>(), Some((1,)), "logind owns its name");
        Self {
            connection,
            registration: RefCell::new(Some(registration)),
            done,
            refusing,
        }
    }
}

impl Drop for Logind {
    /// logind gone from the bus: a test after this one asks a logind of
    /// its own, or none, never this one on its way out. Followed from a
    /// connection of its own, since logind's own sees nothing once closed;
    /// not while a test is failing, whose panic is the one to say.
    fn drop(&mut self) {
        let watcher = (!std::thread::panicking()).then(connection);
        let leaving = watcher
            .as_ref()
            .map(|watcher| followed(watcher, atomos_greeter::power::LOGIND));
        if let Some(registration) = self.registration.take() {
            let _ = self.connection.unregister_object(registration);
        }
        let _ = self.connection.close_sync(gio::Cancellable::NONE);
        if let Some(leaving) = leaving {
            leaving.until_gone();
        }
    }
}
