// SPDX-License-Identifier: Apache-2.0

//! The portal serving on a bus of the test's own, over the fixtures under
//! `tests/fixtures/settings/`: the person's dconf database `user.db`, the
//! site's `site.db` with its lock, and the test schemas.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;

use atomos_dbus::connection::Connection;
use atomos_dbus::message::Message;
use atomos_dbus::value::Value;
use atomos_hardware::pressure::Opener;
use atomos_journal::Recording;
use atomos_namespace::ReverseDomainName;
use atomos_portal::dconf;
use atomos_portal::memory::Level;
use atomos_portal::service::{Places, Portal};
use atomos_portal_interface::Direction;
use atomos_portal_interface::desktop::{NAME, PATH};

use super::bus::{Bus, PATIENCE};

/// A directory of the test's own, under `CARGO_TARGET_TMPDIR` (§5d rule
/// 31): a person's home, which no socket is bound in.
pub(crate) fn directory() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory")
}

/// A fixture's path.
pub(crate) fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/settings")
        .join(name)
}

/// A directory of processes, under `home`, that says this test's own
/// process -- every client the test connects -- runs in its person's
/// manager in `group`, below `user@<uid>.service`: the caller told as the
/// test says, wherever the test itself runs.
pub(crate) fn running_in(home: &Path, group: &str) -> PathBuf {
    placed(home, std::process::id(), group)
}

/// The process `pid` placed in `group` of the person's session beside the
/// test's own: the processes' files of `home` where its control group is
/// read ([`running_in`]).
pub(crate) fn placed(home: &Path, pid: u32, group: &str) -> PathBuf {
    let uid = atomos_syscall::process::getuid().as_raw();
    let processes = home.join("processes");
    let process = processes.join(pid.to_string());
    std::fs::create_dir_all(&process).expect("made");
    std::fs::write(
        process.join("cgroup"),
        format!("0::/user.slice/user-{uid}.slice/user@{uid}.service/{group}\n"),
    )
    .expect("written");
    processes
}

/// Where the test's callers run unless a test says otherwise: a unit of
/// the person's session, the host.
pub(crate) const HOST: &str = "session.slice/atomos-test.service";

/// The places of a person whose home is `home`: the fixtures' databases
/// laid where dconf finds them, the profile naming both, and its callers
/// running as the host ([`HOST`]).
pub(crate) fn places(home: &Path) -> Places {
    let uid = atomos_syscall::process::getuid().as_raw();
    let config = home.join(".config");
    let system = home.join("etc/dconf");
    std::fs::create_dir_all(config.join("dconf")).expect("made");
    std::fs::create_dir_all(system.join("db")).expect("made");
    std::fs::create_dir_all(system.join("profile")).expect("made");
    std::fs::copy(fixture("user.db"), config.join("dconf/user")).expect("copied");
    std::fs::copy(fixture("site.db"), system.join("db/site")).expect("copied");
    std::fs::write(
        system.join("profile/user"),
        "user-db:user\nsystem-db:site\n",
    )
    .expect("written");
    Places {
        uid,
        dconf: dconf::Places {
            uid,
            named: None,
            mandatory: home.join("run/dconf/user"),
            system,
            data: Vec::new(),
            runtime: None,
            config,
        },
        schemas: fixture("schemas/gschemas.compiled"),
        desktops: vec!["atomos".to_owned()],
        direction: Direction::LeftToRight,
        data: home.join(".local/share"),
        processes: running_in(home, HOST),
        // No table there: no file system but the home's keeps a trash.
        mount_table: home.join("mountinfo"),
        // The machine's own, opened once a level as the unit's service
        // manager hands it, which every process may write a trigger of a
        // two-second window into -- by the tests, unprivileged, whose
        // first four wake-ups the trigger does not judge --, and which
        // tells nothing until memory runs short.
        pressure: handed(Path::new("/proc/pressure/memory")),
        opener: Opener::Unprivileged,
        power: super::power::stood_in(home, "balanced").socket,
    }
}

/// The file at `path` opened to be read and written once for each level,
/// as the portal's unit hands the machine's memory pressure file
/// (`OpenFile=`).
pub(crate) fn handed(path: &Path) -> Vec<(Level, File)> {
    Level::ALL
        .into_iter()
        .map(|level| {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .unwrap_or_else(|error| {
                    panic!("{}: {}", path.display(), atomos_error::said(&error))
                });
            (level, file)
        })
        .collect()
}

/// The portal serving on `bus` over `places`, its settings read and its
/// name taken before this returns, as the program does both before it
/// serves: its thread hands back what it said to the journal when the bus
/// stops.
pub(crate) fn serving(bus: &Bus, places: Places) -> JoinHandle<Recording> {
    serving_after(bus, places, || {})
}

/// [`serving`], `between` done after the portal first read the settings and
/// before it follows dconf.
pub(crate) fn serving_after(
    bus: &Bus,
    places: Places,
    between: impl FnOnce(),
) -> JoinHandle<Recording> {
    let mut journal = Recording::default();
    let portal = Portal::new(places, &mut journal);
    between();
    let mut connection = bus.connect();
    let mut portal = portal
        .follow(&mut connection, &mut journal)
        .unwrap_or_else(|error| panic!("following dconf: {}", atomos_error::said(&error)));
    assert_eq!(
        connection.request_name(NAME, 4, PATIENCE).expect("asked"),
        1,
        "the portal holds its name"
    );
    std::thread::spawn(move || {
        portal
            .serve(&mut connection, &mut journal)
            .unwrap_or_else(|error| panic!("served: {}", atomos_error::said(&error)));
        journal
    })
}

/// The texts of the entries of `message` in `journal`, in order: what the
/// portal said, read by its messages' identities (decision 0256).
pub(crate) fn said(journal: &Recording, message: &atomos_catalogue::Entry) -> Vec<String> {
    journal
        .of(message)
        .into_iter()
        .map(|entry| entry.text.clone())
        .collect()
}

/// The one value of the answer to `call`.
pub(crate) fn answer(connection: &mut Connection, call: &Message) -> Value {
    let answer = connection
        .call(call, PATIENCE)
        .unwrap_or_else(|error| panic!("answered: {}", atomos_error::said(&error)));
    answer.body().expect("a body")[0].clone()
}

/// A call of `member` of `interface` on the portal's object, holding `body`.
pub(crate) fn call(interface: ReverseDomainName, member: &str, body: Vec<Value>) -> Message {
    Message::method_call(PATH, member)
        .and_then(|call| call.with_interface(interface))
        .and_then(|call| call.with_destination(NAME.word()))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}
