// SPDX-License-Identifier: Apache-2.0

//! What the crate's tests share: the machine a test stands the authority
//! in -- the kernel's files of its processes and logind's records, written
//! under the test's own directory for processes that truly run, so that
//! each pidfd the authority opens or is handed names a live process whose
//! user, groups and session the test chose -- the table of the tests'
//! actions, the authority served on a system bus of the test's own
//! (`atomos_testkit::bus`), and a client's calls on it.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use atomos_authority::interface::{INTERFACE, PATH};
use atomos_authority::resolve::{Machine, Process};
use atomos_authority::service::{self, Bounds, Settings};
use atomos_authority_model::bus::NAME;
use atomos_authority_model::rights::Ordinary;
use atomos_authority_model::table::{Sources, Table, compile};
use atomos_authority_model::temporary::Temporary;
use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::Message;
use atomos_dbus::value::{Array, Value};
use atomos_namespace::ReverseDomainName;
use atomos_peer::Roots;
use atomos_testkit::bus::{Bus, Configuration};
use atomos_testkit::peers::own_uid;
use atomos_testkit::timeout::Timeout;
use atomos_user_database::accounts::Accounts;
use atomos_user_database::user;

/// How long the bus is waited for, and every answer on it.
pub(crate) const PATIENCE: Duration = Timeout::Answer.duration();

/// The image's accounts: root, `ada` (4000), whom a project would list as
/// its administrator, a person `bob` (4001), the login daemon's account, and the tests' mechanism's,
/// which is the test's own user: the test's process, which connects to
/// the bus as its own user and is checked as it, asks as the mechanism
/// that owns the actions it checks for others -- as logind and systemd,
/// root, do on a machine.
pub(crate) fn passwd() -> String {
    format!(
        "root:x:0:0:root:/root:/bin/sh\n\
         ada:x:4000:4000:Ada:/home/ada:/bin/bash\n\
         bob:x:4001:4001:Bob:/home/bob:/bin/bash\n\
         atomos-login:x:990:990::/:/usr/sbin/nologin\n\
         example-mechanism:x:{}:{}::/:/usr/sbin/nologin\n",
        own_uid(),
        own_uid()
    )
}

/// The image's accounts as systemd's user database lists them: a record of
/// each line of [`passwd`], its name and its number.
pub(crate) fn users() -> Vec<user::Record> {
    passwd()
        .lines()
        .map(|line| {
            let mut fields = line.split(':');
            let (Some(name), Some(_), Some(uid)) = (fields.next(), fields.next(), fields.next())
            else {
                panic!("a line of the tests' accounts: {line}");
            };
            user::read(format!(r#"{{"userName":"{name}","uid":{uid}}}"#).as_bytes())
                .expect("a record of the tests' accounts")
        })
        .collect()
}

/// The image's groups.
pub(crate) const GROUP: &str = "root:x:0:\nsudo:x:27:bob\n";

/// `ada`, whom a project would list as its administrator, of a number no
/// user of a build machine has: no list reaches the authority
/// (D-20261231-0133), so she is a person as any.
pub(crate) const ADMINISTRATOR: u32 = 4000;

/// A person, `bob`.
pub(crate) const PERSON: u32 = 4001;

/// run0's action.
pub(crate) const UNITS: &str = "org.freedesktop.systemd1.manage-units";

/// logind's console switch.
pub(crate) const CHVT: &str = "org.freedesktop.login1.chvt";

/// The tests' mechanism's actions, each classified ordinary: it reaches
/// nothing of root's.
const ORDINARY: [Ordinary<'static>; 3] = [
    Ordinary {
        action: "org.example.Mechanism.read",
        reason: "the tests' mechanism's state read",
    },
    Ordinary {
        action: "org.example.Mechanism.administer",
        reason: "the tests' mechanism, which reaches nothing of root's",
    },
    Ordinary {
        action: "org.example.Mechanism.nothing",
        reason: "the tests' mechanism, which reaches nothing of root's",
    },
];

/// The tests' actions' files, by name.
fn policies() -> Vec<(String, Vec<u8>)> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/actions");
    let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(directory)
        .expect("the fixtures")
        .map(|entry| {
            let path = entry.expect("an entry").path();
            let name = path
                .file_name()
                .expect("a name")
                .to_string_lossy()
                .into_owned();
            (name, std::fs::read(&path).expect("a file"))
        })
        .collect();
    files.sort();
    files
}

/// The table of the tests' actions.
pub(crate) fn table() -> Table {
    let files = policies();
    let borrowed: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();
    let accounts = passwd();
    compile(&Sources {
        policies: &borrowed,
        scripts: &[],
        passwd: &accounts,
        group: GROUP,
        persons: &["ada", "bob"],
        groups: &[],
        ordinary: &ORDINARY,
    })
    .expect("the tests' table")
}

/// Where a process stands, as logind's record of its session says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Seat {
    /// In no session.
    None,
    /// In a session at no seat: an SSH login.
    Remote,
    /// In a seat's session that is not the active one.
    Behind,
    /// In the active session of a seat.
    Active,
}

/// The machine a test stands the authority in: the kernel's files of the
/// processes and logind's records, under the test's own directory.
pub(crate) struct Stage {
    directory: tempfile::TempDir,
    /// Where the processes' files are.
    pub(crate) proc: PathBuf,
    /// Where logind's records are.
    pub(crate) roots: Roots,
    /// The sessions written, numbered from one.
    sessions: u32,
}

impl Stage {
    /// A machine with no process written.
    pub(crate) fn new() -> Self {
        let directory = tempfile::tempdir().expect("a directory");
        let written = atomos_testkit::peers::written(directory.path(), (0, 0), &[], None);
        let proc = directory.path().join("proc");
        std::fs::create_dir_all(&proc).expect("the processes' directory");
        Self {
            directory,
            proc,
            roots: Roots {
                groups: written.groups,
                users: written.users,
                sessions: written.sessions,
            },
            sessions: 0,
        }
    }

    /// Process `pid`, started at `start`, running as `uid` in `groups`,
    /// standing at `seat`: its `stat`, `status` and `cgroup`, and its
    /// session's record.
    pub(crate) fn stand(&mut self, pid: u32, start: u64, uid: u32, groups: &[u32], seat: Seat) {
        let process = self.proc.join(pid.to_string());
        std::fs::create_dir_all(&process).expect("the process's directory");
        std::fs::write(
            process.join("stat"),
            format!(
                "{pid} (a (test) program) S 1 {pid} {pid} 0 -1 4194560 100 0 0 0 1 1 0 0 20 0 1 0 \
                 {start} 9000000 300 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0\n"
            ),
        )
        .expect("its stat");
        let listed: Vec<String> = groups.iter().map(u32::to_string).collect();
        std::fs::write(
            process.join("status"),
            format!(
                "Name:\tprogram\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{uid}\t{uid}\t{uid}\t{uid}\n\
                 Groups:\t{} \n",
                listed.join(" ")
            ),
        )
        .expect("its status");
        let group = if seat == Seat::None {
            format!("/system.slice/test-{pid}.service")
        } else {
            self.sessions += 1;
            let id = self.sessions;
            let place = match seat {
                Seat::Remote => String::new(),
                _ => "SEAT=seat0\n".to_owned(),
            };
            let (active, state) = if seat == Seat::Active {
                (1, "active")
            } else {
                (0, "online")
            };
            std::fs::write(
                self.roots.sessions.join(id.to_string()),
                format!(
                    "UID={uid}\nACTIVE={active}\nSTATE={state}\nCLASS=user\n\
                     SCOPE=session-{id}.scope\n{place}SERVICE=sshd\nLEADER={pid}\n"
                ),
            )
            .expect("its session");
            format!("/user.slice/user-{uid}.slice/session-{id}.scope")
        };
        atomos_testkit::peers::placed(&self.proc, pid, &group);
    }

    /// The machine as the authority reads it.
    pub(crate) fn machine(&self) -> Machine {
        Machine {
            proc: self.proc.clone(),
            roots: self.roots.clone(),
        }
    }

    /// The test's own directory.
    pub(crate) fn directory(&self) -> &Path {
        self.directory.path()
    }
}

/// A process that runs until it is dropped: `cat`, reading its standard
/// input until that closes.
pub(crate) struct Running(Child);

impl Running {
    /// One, started.
    pub(crate) fn start() -> Self {
        Self(
            atomos_testkit::run::orphanless("cat")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .expect("cat"),
        )
    }

    /// Its number.
    pub(crate) fn pid(&self) -> u32 {
        self.0.id()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.wait();
    }
}

/// This test process's number.
pub(crate) fn own() -> u32 {
    std::process::id()
}

/// The settings the authority serves the test by: `table`, the tests'
/// accounts, the `stage`'s machine, and a clock at `now`.
pub(crate) fn settings(table: Table, stage: &Stage) -> Settings {
    Settings {
        table,
        accounts: Accounts::of(&users()),
        machine: stage.machine(),
        patience: PATIENCE,
        bounds: Bounds::SERVICE,
        clock: || 1_000,
    }
}

/// The authority served by `settings` on a system bus of the test's own,
/// keeping `temporary`, for as long as `driven` drives it with a
/// connection of its own -- the bus stopped afterwards, which ends it:
/// how it ended, what it said, and the authorisations it kept.
pub(crate) fn served(
    settings: &Settings,
    temporary: Temporary<Process>,
    driven: impl FnOnce(&mut Connection),
) -> (Result<(), service::Error>, String, Temporary<Process>) {
    let mut bus = Bus::configured("authority", Configuration::system().owning(NAME));
    let serving_on = Connection::open(bus.address(), PATIENCE).expect("the service's connection");
    std::thread::scope(|scope| {
        let (ready, readied) = mpsc::channel();
        let serving = scope.spawn(move || {
            let mut connection = serving_on;
            let mut temporary = temporary;
            let mut journal = Vec::new();
            let ended = service::serve(
                &mut connection,
                settings,
                &mut temporary,
                &mut journal,
                || {
                    let _ = ready.send(());
                },
            );
            (ended, String::from_utf8(journal).expect("text"), temporary)
        });
        readied
            .recv_timeout(Timeout::Start.duration())
            .expect("the authority holds its name within its bound");
        let mut client = Connection::open(bus.address(), PATIENCE).expect("a client");
        let drove = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| driven(&mut client)));
        bus.stop();
        let ended = serving.join().expect("the service's thread");
        if let Err(failure) = drove {
            std::panic::resume_unwind(failure);
        }
        ended
    })
}

/// A call of the authority's `member` with `body`, as `interface` -- or
/// the authority's own -- on `path`.
pub(crate) fn call_on(
    path: &str,
    interface: ReverseDomainName,
    member: &str,
    body: Vec<Value>,
) -> Message {
    Message::method_call(path, member)
        .and_then(|call| call.with_interface(interface))
        .and_then(|call| call.with_destination(NAME))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// What `client` is answered calling the authority's `member` with `body`:
/// the answer's body, or the error's name and text.
pub(crate) fn asked(
    client: &mut Connection,
    member: &str,
    body: Vec<Value>,
) -> Result<Vec<Value>, (String, String)> {
    answered(client, &call_on(PATH, INTERFACE, member, body))
}

/// What `client` is answered for `call`.
pub(crate) fn answered(
    client: &mut Connection,
    call: &Message,
) -> Result<Vec<Value>, (String, String)> {
    match client.call(call, PATIENCE) {
        Ok(answer) => Ok(answer.body().expect("a body").to_vec()),
        Err(connection::Error::Refused { name, text }) => Err((name, text)),
        Err(other) => panic!("the call failed: {}", atomos_error::said(&other)),
    }
}

/// A subject as polkit's clients name one: `kind` and its fields.
pub(crate) fn subject(kind: &str, fields: Vec<(&str, Value)>) -> Value {
    Value::Struct(vec![
        Value::from(kind),
        Value::Array(Array::variant_dictionary(
            fields
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value)),
        )),
    ])
}

/// Process `pid`, started at `start`, as a `unix-process` subject.
pub(crate) fn process(pid: u32, start: u64) -> Value {
    subject(
        "unix-process",
        vec![
            ("pid", Value::Uint32(pid)),
            ("start-time", Value::Uint64(start)),
        ],
    )
}

/// Details as the bus carries them.
pub(crate) fn details(entries: &[(&str, &str)]) -> Value {
    Value::Array(Array::string_dictionary(
        entries
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
    ))
}

/// `CheckAuthorization`'s arguments: `subject`, `action`, `details`, the
/// flag that allows a person to be asked, and a cancellation identifier.
pub(crate) fn check(subject: Value, action: &str, details: Value) -> Vec<Value> {
    vec![
        subject,
        Value::from(action),
        details,
        Value::Uint32(1),
        Value::from("cancel-1"),
    ]
}

/// The result `(bba{ss})` an answer to `CheckAuthorization` holds: whether
/// authorised, whether a challenge, and the details.
pub(crate) fn result(body: &[Value]) -> (bool, bool, Vec<(String, String)>) {
    let [Value::Struct(fields)] = body else {
        panic!("no result: {body:?}");
    };
    let [
        Value::Boolean(authorised),
        Value::Boolean(challenge),
        Value::Array(details),
    ] = fields.as_slice()
    else {
        panic!("no result: {fields:?}");
    };
    let details = details
        .entries()
        .map(|(key, value)| {
            (
                key.string().expect("a key").to_owned(),
                value.string().expect("a value").to_owned(),
            )
        })
        .collect();
    (*authorised, *challenge, details)
}
