// SPDX-License-Identifier: GPL-3.0-or-later

//! What the agent reaches, played by the test: a machine's places -- the
//! agent's session as logind keeps it, the processes' groups and the
//! account database -- in a directory of the test's own ([`World`]);
//! polkitd on the run's own system bus ([`Polkitd`]), where polkitd's
//! name, and no other, may be owned, as on a machine; polkit's helper on a
//! socket of the test's own ([`Helper`]); and a monitor that copies every
//! message of the bus ([`Monitor`]).

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};

use atomos_journal::Recording;
use atomos_peer::Roots;
use atomos_polkit_agent::authentication::Journal;
use atomos_polkit_agent::interface;
use atomos_polkit_agent::session::Places;
use atomos_user_database::multiplexer::{Multiplexer, Records, user};
use atomos_user_database::{Database, WITHIN};
use gio::prelude::*;

/// The agent's session's ID.
pub(crate) const SESSION: &str = "7";

/// A subject in the agent's session's scope.
pub(crate) const IN_SESSION: u32 = 4242;
/// A subject of the person's own service manager.
pub(crate) const IN_MANAGER: u32 = 4343;
/// A subject of another session of the person's.
pub(crate) const IN_OTHER_SESSION: u32 = 4444;
/// A subject of another person's session.
pub(crate) const OF_ANOTHER_PERSON: u32 = 4545;
/// A subject of a system service.
pub(crate) const OF_THE_SYSTEM: u32 = 4646;
/// A subject whose groups name no unified hierarchy.
pub(crate) const UNPLACED: u32 = 4747;
/// A subject that has no directory: ended.
pub(crate) const ENDED: u32 = 4848;
/// A subject in a group of the person's manager that is no unit's: a
/// slice of it.
pub(crate) const IN_A_MANAGER_S_SLICE: u32 = 4949;

/// The account of the test's own user in the world's account database,
/// which the fake polkitd runs as.
pub(crate) const PERSON: &str = "ada";

/// The test's own user.
pub(crate) fn uid() -> u32 {
    atomos_syscall::process::getuid().as_raw()
}

/// A machine's places, in a directory of the test's own.
pub(crate) struct World {
    directory: tempfile::TempDir,
    /// The user database: root, the person, and another.
    multiplexer: Multiplexer,
}

impl World {
    /// The places of a person, the test's own user, whose desktop session
    /// is [`SESSION`] and holds the test's process, and is their display
    /// session; with a subject of each placement.
    pub(crate) fn new() -> Self {
        let directory = atomos_testkit::shallow::directory("polkit").unwrap_or_else(|error| {
            panic!(
                "a directory of the test's own: {}",
                atomos_error::said(&error)
            )
        });
        let uid = uid();
        let mut ada = user("ada", uid);
        ada["realName"] = "Ada Lovelace,,,".into();
        let multiplexer = Multiplexer::serving(
            &directory.path().join("userdb/io.systemd.Multiplexer"),
            Records {
                users: vec![user("root", 0), ada, user("bob", uid + 1)],
                ..Records::default()
            },
        )
        .expect("the multiplexer serving");
        let world = Self {
            directory,
            multiplexer,
        };
        let pid = std::process::id();
        world.write(
            &format!("sessions/{SESSION}"),
            &format!(
                "# This is private data. Do not parse.\nUID={uid}\nUSER=ada\nACTIVE=1\n\
                 STATE=active\nSCOPE=session-{SESSION}.scope\nSERVICE=atomos-desktop\n\
                 CLASS=user\nLEADER={pid}\n"
            ),
        );
        world.write(
            &format!("groups/user.slice/user-{uid}.slice/session-{SESSION}.scope/cgroup.procs"),
            &format!("1\n{pid}\n"),
        );
        world.display(SESSION);
        let slice = format!("/user.slice/user-{uid}.slice");
        for (pid, group) in [
            (IN_SESSION, format!("{slice}/session-{SESSION}.scope")),
            (
                IN_MANAGER,
                format!("{slice}/user@{uid}.service/app.slice/app-console.scope"),
            ),
            (IN_OTHER_SESSION, format!("{slice}/session-8.scope")),
            (
                OF_ANOTHER_PERSON,
                format!("/user.slice/user-{}.slice/session-9.scope", uid + 1),
            ),
            (OF_THE_SYSTEM, "/system.slice/udisks2.service".to_owned()),
            (
                IN_A_MANAGER_S_SLICE,
                format!("{slice}/user@{uid}.service/app.slice"),
            ),
        ] {
            world.write(&format!("proc/{pid}/cgroup"), &format!("0::{group}\n"));
        }
        world.write(&format!("proc/{UNPLACED}/cgroup"), "1:name=systemd:/\n");
        world
    }

    /// Writes `text` to the file `path` of the world, its directories
    /// made.
    pub(crate) fn write(&self, path: &str, text: &str) {
        let path = self.directory.path().join(path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap_or_else(|error| {
                panic!("{}: {}", parent.display(), atomos_error::said(&error))
            });
        }
        std::fs::write(&path, text)
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
    }

    /// Makes `session` the person's display session.
    pub(crate) fn display(&self, session: &str) {
        self.write(
            &format!("users/{}", uid()),
            &format!("NAME=ada\nSTATE=active\nDISPLAY={session}\n"),
        );
    }

    /// The places of the world.
    pub(crate) fn places(&self) -> Places {
        let root = self.directory.path();
        Places {
            peer: Roots {
                groups: root.join("groups"),
                users: root.join("users"),
                sessions: root.join("sessions"),
            },
            processes: root.join("proc"),
        }
    }

    /// The user database.
    pub(crate) fn accounts(&self) -> Database {
        Database::at(self.multiplexer.socket().to_path_buf(), WITHIN)
    }

    /// The user database's multiplexer, which a test may have answer
    /// otherwise.
    pub(crate) fn multiplexer(&self) -> &Multiplexer {
        &self.multiplexer
    }

    /// Where the helper listens.
    pub(crate) fn socket(&self) -> PathBuf {
        self.directory.path().join("helper")
    }
}

<<<<<<< HEAD
/// A journal whose entries a test reads back: each its priority and its
/// message, and each said on to the process's journal, where the harness
/// keeps it for `atomos_desktop_testkit::journal::awaited`.
struct Kept(Rc<RefCell<Vec<String>>>);

impl atomos_journal::Journal for Kept {
    fn record(&mut self, entry: &atomos_journal::entry::Entry<'_>) {
        self.0
            .borrow_mut()
            .push(format!("{}{}", entry.priority, entry.message));
        atomos_journal::record(entry);
    }
}

/// The lines the journal was told, each with its priority.
||||||| 342d21d3e4d
/// A journal whose entries a test reads back: each its priority and its
/// message.
struct Kept(Rc<RefCell<Vec<String>>>);

impl atomos_journal::Journal for Kept {
    fn record(&mut self, entry: &atomos_journal::entry::Entry<'_>) {
        self.0
            .borrow_mut()
            .push(format!("{}{}", entry.priority, entry.message));
    }
}

/// The lines the journal was told, each with its priority.
=======
/// The journal a test hands the agent, read back: one [`Recording`].
>>>>>>> 6465ca1304e
#[derive(Clone, Default)]
pub(crate) struct Said {
    recording: Rc<RefCell<Recording>>,
}

impl Said {
    /// The journal that keeps what it is told.
    pub(crate) fn journal(&self) -> Journal {
        self.recording.clone()
    }

    /// The text of every entry told so far, in order.
    pub(crate) fn lines(&self) -> Vec<String> {
        self.recording
            .borrow()
            .entries
            .iter()
            .map(|entry| entry.text.clone())
            .collect()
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
    .unwrap_or_else(|error| {
        panic!(
            "a connection to the system bus: {}",
            atomos_error::said(&error)
        )
    })
}

/// polkitd's interface, the part the agent calls.
const AUTHORITY_XML: &str = r#"<node>
  <interface name="org.freedesktop.PolicyKit1.Authority">
    <method name="RegisterAuthenticationAgent">
      <arg name="subject" type="(sa{sv})" direction="in"/>
      <arg name="locale" type="s" direction="in"/>
      <arg name="object_path" type="o" direction="in"/>
    </method>
    <method name="UnregisterAuthenticationAgent">
      <arg name="subject" type="(sa{sv})" direction="in"/>
      <arg name="object_path" type="o" direction="in"/>
    </method>
  </interface>
</node>"#;

/// What a call of polkitd's to the agent was answered: nothing yet, or
/// the answer -- `Ok` for an empty reply, the D-Bus error's name else.
pub(crate) type Answer = Rc<RefCell<Option<Result<(), String>>>>;

/// polkitd, played on the system bus: it owns its name, records the
/// agent's registrations and calls the agent as polkitd does.
pub(crate) struct Polkitd {
    /// Its connection.
    pub(crate) connection: gio::DBusConnection,
    /// Its object's registration.
    pub(crate) registration: RefCell<Option<gio::RegistrationId>>,
    /// The registrations' arguments, in order.
    pub(crate) registered: Rc<RefCell<Vec<glib::Variant>>>,
    /// The unregistrations' arguments, in order.
    pub(crate) unregistered: Rc<RefCell<Vec<glib::Variant>>>,
    /// Whether a registration or an unregistration is refused.
    pub(crate) refusing: Rc<Cell<bool>>,
}

impl Polkitd {
    /// polkitd, owning its name on the system bus.
    pub(crate) fn start() -> Self {
        let connection = connection();
        let polkitd = Self {
            connection,
            registration: RefCell::new(None),
            registered: Rc::default(),
            unregistered: Rc::default(),
            refusing: Rc::default(),
        };
        let info = gio::DBusNodeInfo::for_xml(AUTHORITY_XML)
            .ok()
            .and_then(|node| node.lookup_interface(interface::AUTHORITY_INTERFACE))
            .unwrap_or_else(|| panic!("polkitd's interface reads"));
        let registered = polkitd.registered.clone();
        let unregistered = polkitd.unregistered.clone();
        let refusing = polkitd.refusing.clone();
        let registration = polkitd
            .connection
            .register_object(interface::AUTHORITY_PATH, &info)
            .method_call(move |_, _, _, _, method, parameters, invocation| {
                if method == "RegisterAuthenticationAgent" {
                    registered.borrow_mut().push(parameters);
                } else {
                    unregistered.borrow_mut().push(parameters);
                }
                if refusing.get() {
                    invocation.return_dbus_error(interface::FAILED, "refused by the test");
                } else {
                    invocation.return_value(None);
                }
            })
            .build()
            .unwrap_or_else(|error| panic!("polkitd's object: {}", atomos_error::said(&error)));
        polkitd.registration.replace(Some(registration));
        polkitd.own();
        polkitd
    }

    /// Owns polkitd's name, the first in the queue.
    fn own(&self) {
        let answer = self
            .connection
            .call_sync(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "RequestName",
                Some(&(interface::AUTHORITY, 4_u32).to_variant()),
                None,
                gio::DBusCallFlags::NONE,
                -1,
                gio::Cancellable::NONE,
            )
            .unwrap_or_else(|error| panic!("polkitd's name: {}", atomos_error::said(&error)));
        assert_eq!(answer.get::<(u32,)>(), Some((1,)), "polkitd owns its name");
    }

    /// Lets polkitd's name go.
    pub(crate) fn release(&self) {
        self.connection
            .call_sync(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "ReleaseName",
                Some(&(interface::AUTHORITY,).to_variant()),
                None,
                gio::DBusCallFlags::NONE,
                -1,
                gio::Cancellable::NONE,
            )
            .unwrap_or_else(|error| {
                panic!("polkitd's name let go: {}", atomos_error::said(&error))
            });
    }

    /// Calls `member` of the agent at `agent` with `arguments`, as polkitd
    /// does: with no bound on its answer.
    pub(crate) fn call(&self, agent: &str, member: &str, arguments: &glib::Variant) -> Answer {
        call(&self.connection, agent, member, arguments)
    }

    /// Asks the agent at `agent` to authenticate for a request of
    /// `cookie`, for `subject`, as one of `identities`.
    pub(crate) fn begin(
        &self,
        agent: &str,
        cookie: &str,
        subject: Option<u32>,
        identities: &[Identity],
    ) -> Answer {
        self.call(
            agent,
            "BeginAuthentication",
            &begin_arguments(cookie, subject, identities),
        )
    }

    /// Withdraws the request of `cookie` from the agent at `agent`.
    pub(crate) fn cancel(&self, agent: &str, cookie: &str) -> Answer {
        self.call(agent, "CancelAuthentication", &(cookie,).to_variant())
    }
}

impl Drop for Polkitd {
    fn drop(&mut self) {
        if let Some(registration) = self.registration.take() {
            let _ = self.connection.unregister_object(registration);
        }
        let _ = self.connection.close_sync(gio::Cancellable::NONE);
    }
}

/// Calls `member` of the agent at `agent` on `connection`, the answer kept.
pub(crate) fn call(
    connection: &gio::DBusConnection,
    agent: &str,
    member: &str,
    arguments: &glib::Variant,
) -> Answer {
    let answer: Answer = Rc::default();
    let future = connection.call_future(
        Some(agent),
        interface::PATH,
        interface::INTERFACE,
        member,
        Some(arguments),
        None,
        gio::DBusCallFlags::NONE,
        i32::MAX,
    );
    let kept = answer.clone();
    glib::MainContext::default().spawn_local(async move {
        let result = future.await.map(drop).map_err(|error| {
            gio::DBusError::remote_error(&error)
                .map_or_else(|| atomos_error::said(&error), |name| name.to_string())
        });
        kept.replace(Some(result));
    });
    answer
}

/// An identity polkitd offers.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Identity {
    /// A `unix-user` with its user ID.
    User(u32),
    /// A `unix-group`, which the agent passes over.
    Group(u32),
}

/// `BeginAuthentication`'s arguments, as polkitd writes them.
pub(crate) fn begin_arguments(
    cookie: &str,
    subject: Option<u32>,
    identities: &[Identity],
) -> glib::Variant {
    let mut details = HashMap::new();
    details.insert("polkit.caller-pid".to_owned(), "1".to_owned());
    if let Some(subject) = subject {
        details.insert("polkit.subject-pid".to_owned(), subject.to_string());
    }
    let identities: Vec<(String, HashMap<String, glib::Variant>)> = identities
        .iter()
        .map(|identity| {
            let (kind, key, id) = match identity {
                Identity::User(uid) => ("unix-user", "uid", uid),
                Identity::Group(gid) => ("unix-group", "gid", gid),
            };
            let mut values = HashMap::new();
            values.insert(key.to_owned(), id.to_variant());
            (kind.to_owned(), values)
        })
        .collect();
    (
        "org.freedesktop.udisks2.filesystem-mount",
        "Authentication is required to mount Backup (/dev/sdb1)",
        "drive-removable-media",
        details,
        cookie,
        identities,
    )
        .to_variant()
}

/// What the helper does in each conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Script {
    /// Says an information first where one is given, asks `Password: `,
    /// and says `SUCCESS` for the right answer; for a wrong one PAM's error
    /// first where one is given, then `FAILURE`.
    Password {
        /// The right answer.
        right: &'static str,
        /// An information said before the prompt.
        info: Option<&'static str>,
        /// PAM's error said before a failure.
        error: Option<&'static str>,
    },
    /// Closes the connection without a word.
    Silent,
    /// Says an information, then a line of no protocol's.
    Garbage,
    /// Asks, and then shuts its reading: the answer cannot be written.
    Deaf,
    /// Asks, waits for the answer and closes without reading it: the
    /// agent's reading is reset.
    Reset,
    /// Asks, and waits until the agent closes.
    Waiting,
}

/// What the helper heard in one conversation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Heard {
    /// The account it was asked to authenticate.
    pub(crate) account: String,
    /// The request's cookie.
    pub(crate) cookie: String,
    /// Each answer, without its newline.
    pub(crate) answers: Vec<String>,
    /// Whether the agent closed the connection.
    pub(crate) closed: bool,
}

/// polkit's helper, played on a socket of the test's own: a thread
/// accepts, and each conversation runs on a thread of its own.
///
/// It speaks the protocol as polkit 128 writes it
/// (`src/polkitagent/polkitagenthelper-pam.c` and
/// `polkitagenthelperprivate.c`, tag `128`), which it was read from:
///
/// - the opening: with `--socket-activated`, the account and then the
///   cookie, each read by `read_cookie` -- `char
///   buf[POLKIT_AGENT_MAX_COOKIE + 2]; /* +1 for newline, +1 for NUL */`,
///   `fgets (buf, sizeof(buf), stdin)`, refused where `buf[strlen (buf) -
///   1] != '\n'` (`EOVERFLOW`), then `g_strchomp (buf)`;
/// - each word of PAM's: `send_to_helper` writes `fprintf (stdout, "%s ",
///   str1)`, the message with one trailing newline cut, `escaped =
///   g_strescape (tmp2, NULL)` and `fputc ('\n', stdout)` -- the words
///   `PAM_PROMPT_ECHO_OFF`, `PAM_PROMPT_ECHO_ON`, `PAM_ERROR_MSG` and
///   `PAM_TEXT_INFO`;
/// - each answer: `char buf[PAM_MAX_RESP_SIZE];`, `fgets (buf, sizeof buf,
///   stdin)`, its trailing newline cut;
/// - the end: `fprintf (stdout, "SUCCESS\n")` after it told polkitd, or
///   `fprintf (stdout, "FAILURE\n")`.
///
/// It stands in until the QEMU step speaks to the real socket-activated
/// helper of the polkit atomos builds (roadmap M22.13), which then is the
/// protocol's proof.
pub(crate) struct Helper {
    heard: Arc<Mutex<Vec<Heard>>>,
}

impl Helper {
    /// The helper listening at `socket`, speaking as `script` says.
    pub(crate) fn start(socket: &Path, script: Script) -> Self {
        let listener = UnixListener::bind(socket)
            .unwrap_or_else(|error| panic!("{}: {}", socket.display(), atomos_error::said(&error)));
        let heard: Arc<Mutex<Vec<Heard>>> = Arc::default();
        let kept = heard.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let heard = kept.clone();
                std::thread::spawn(move || converse(&stream, script, &heard));
            }
        });
        Self { heard }
    }

    /// Every conversation so far.
    pub(crate) fn heard(&self) -> Vec<Heard> {
        self.heard
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// One conversation of the helper's.
fn converse(stream: &UnixStream, script: Script, heard: &Mutex<Vec<Heard>>) {
    let mut reader = BufReader::new(stream);
    let mut line = || {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(line.trim_end_matches('\n').to_owned()),
        }
    };
    let (Some(account), Some(cookie)) = (line(), line()) else {
        return;
    };
    let index = {
        let mut heard = heard.lock().unwrap_or_else(PoisonError::into_inner);
        heard.push(Heard {
            account,
            cookie,
            ..Heard::default()
        });
        heard.len() - 1
    };
    atomos_desktop_testkit::wait::announce();
    let record = |change: &dyn Fn(&mut Heard)| {
        let mut heard = heard.lock().unwrap_or_else(PoisonError::into_inner);
        change(&mut heard[index]);
        drop(heard);
        // What a test waits for on the main context: told it, as a
        // helper's word reaches the agent there.
        atomos_desktop_testkit::wait::announce();
    };
    let mut writer = stream;
    let mut say = |text: &str| {
        let _ = writer.write_all(text.as_bytes());
    };
    match script {
        Script::Password { right, info, error } => {
            if let Some(info) = info {
                say(&format!("PAM_TEXT_INFO {info}\n"));
            }
            say("PAM_PROMPT_ECHO_OFF Password: \n");
            let Some(answer) = line() else {
                record(&|heard| heard.closed = true);
                return;
            };
            record(&|heard| heard.answers.push(answer.clone()));
            if answer == right {
                say("SUCCESS\n");
            } else {
                if let Some(complaint) = error {
                    say(&format!("PAM_ERROR_MSG {complaint}\n"));
                }
                say("FAILURE\n");
            }
        }
        Script::Silent => {}
        Script::Garbage => say("PAM_TEXT_INFO Starting\nNONSENSE\n"),
        Script::Deaf => {
            say("PAM_PROMPT_ECHO_OFF Password: \n");
            let _ = stream.shutdown(std::net::Shutdown::Read);
            // Held open, deaf, while the process lasts: the agent's
            // answer meets a socket that reads nothing.
            loop {
                std::thread::park();
            }
        }
        Script::Reset => {
            say("PAM_PROMPT_ECHO_OFF Password: \n");
            // Closed with the answer read in part: the agent's reading is
            // reset.
            let mut first = [0_u8; 1];
            let _ = (&*stream).read(&mut first);
        }
        Script::Waiting => {
            say("PAM_PROMPT_ECHO_OFF Password: \n");
            while let Some(answer) = line() {
                record(&|heard| heard.answers.push(answer.clone()));
            }
            record(&|heard| heard.closed = true);
        }
    }
}

/// Every message of the bus, copied as a monitor sees it.
pub(crate) struct Monitor {
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    connection: gio::DBusConnection,
}

impl Monitor {
    /// A monitor of every message on the system bus from now on.
    pub(crate) fn start() -> Self {
        let connection = connection();
        let seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let kept = seen.clone();
        connection.add_filter(move |_, message, incoming| {
            if incoming && let Ok(blob) = message.to_blob(gio::DBusCapabilityFlags::empty()) {
                kept.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(blob);
            }
            // A monitor that sends anything is dropped by the bus, and GDBus
            // answers a call no object takes: a call seen goes no further.
            // The monitor's own call to become one goes out.
            (!incoming || message.message_type() != gio::DBusMessageType::MethodCall)
                .then(|| message.clone())
        });
        connection
            .call_sync(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus.Monitoring",
                "BecomeMonitor",
                Some(&(Vec::<String>::new(), 0_u32).to_variant()),
                None,
                gio::DBusCallFlags::NONE,
                -1,
                gio::Cancellable::NONE,
            )
            .unwrap_or_else(|error| panic!("a monitor of the bus: {}", atomos_error::said(&error)));
        Self { seen, connection }
    }

    /// Every message seen so far, as its bytes.
    pub(crate) fn seen(&self) -> Vec<Vec<u8>> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        let _ = self.connection.close_sync(gio::Cancellable::NONE);
    }
}
