// SPDX-License-Identifier: Apache-2.0

//! A program of the person's that takes systemd's name on her session bus
//! (attack-r19-1): the session bus lets any connection of hers take a name
//! its owner allows to be replaced, and systemd's user manager allows it --
//! it asks for its name allowing replacement and not to be queued
//! (sd-bus's `SD_BUS_NAME_ALLOW_REPLACEMENT`, without `SD_BUS_NAME_QUEUE`),
//! so that a manager re-executed takes it over. The program takes the name,
//! says so, holds it until it is told to give it back, lets it go, says so,
//! and says who holds it next: the manager, once re-executed.
//!
//! The QEMU claim of the person's manager's anchoring (atomos-cli's
//! `acceptance::portal`) runs this program's one test in the guest, as
//! ada, on her session's bus, told by the two variables [`BUS`] and
//! [`UNTIL`]: while it holds the name, the compositor refuses the portal's
//! name as an impostor's; once it let go, the claim has her manager
//! re-executed. Here the test plays both: a bus of its own with a manager
//! that holds the name as systemd's does, and is re-executed once the name
//! is let go, and the word to give it back.
//!
//! Requirement: REQ-PERM-98 (the brief of personsmanager, its QEMU claim).
//! Technique: state transition -- held by the manager, taken, let go, held
//! by the manager re-executed.

use std::fs::File;
use std::io::{PipeReader, Read as _};
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_dbus::connection::Connection;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Argument, Kind, Message};
use atomos_dbus::specified::{BUS as DRIVER, BUS_PATH};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_testkit::bus::Bus;
use atomos_testkit::timeout::Timeout;

/// The variable that names the bus whose systemd's name the program takes:
/// the person's session bus, in the claim.
const BUS: &str = "ATOMOS_IMPOSTOR_BUS";

/// The variable that names the file the program is told by to let the
/// name go: a FIFO -- or a pipe -- whose end, its writer closing it,
/// tells.
const UNTIL: &str = "ATOMOS_IMPOSTOR_UNTIL";

/// systemd's name on the bus, as `org.freedesktop.systemd1(5)` gives it.
const SYSTEMD: &str = "org.freedesktop.systemd1";

/// `RequestName`'s flags, as the D-Bus specification numbers them.
const ALLOW_REPLACEMENT: u32 = 1;
const REPLACE_EXISTING: u32 = 2;
const DO_NOT_QUEUE: u32 = 4;

/// `RequestName`'s answer of the primary owner.
const PRIMARY_OWNER: u32 = 1;

/// How long a call, and the bus's word of the name's next owner, is
/// waited for.
const PATIENCE: Duration = Timeout::Answer.duration();

/// systemd's name, as a name to request.
const NAME: ReverseDomainName = ReverseDomainName::standard(Standard::FreeDesktop, SYSTEMD);

/// Where the program takes the name, and what tells it to let it go.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Place {
    /// The bus's address.
    bus: String,
    /// The FIFO whose end tells.
    until: PathBuf,
}

/// The place `variable` -- the process's environment -- hands, where it
/// names both; none where the test plays one.
fn handed(variable: impl Fn(&str) -> Option<String>) -> Option<Place> {
    Some(Place {
        bus: variable(BUS)?,
        until: PathBuf::from(variable(UNTIL)?),
    })
}

/// A bus of the test's own with a manager holding systemd's name as
/// systemd's user manager does; the word to let it go, said once the name
/// was taken -- a pipe, its writer closed --; and the manager re-executed
/// once the name was let go, its new connection's unique name answered.
struct Played {
    bus: Bus,
    manager: String,
    told: PipeReader,
    reexecuted: std::thread::JoinHandle<(String, Connection)>,
}

impl Played {
    fn start() -> Self {
        let bus = Bus::start("systemd-client-impostor");
        let mut manager = bus.connect();
        assert_eq!(
            manager
                .request_name(NAME, ALLOW_REPLACEMENT | DO_NOT_QUEUE, PATIENCE)
                .expect("the name"),
            PRIMARY_OWNER
        );
        let unique = manager.unique_name().to_string();
        let (told, telling) = std::io::pipe().expect("a pipe");
        let mut watcher = bus.connect();
        let address = bus.address().to_owned();
        let reexecuted = std::thread::spawn({
            let unique = unique.clone();
            move || {
                watcher
                    .add_match(&changes_of_the_name(), PATIENCE)
                    .expect("listened");
                // Told once another holds the name: the pipe's writer
                // closed.
                assert!(
                    next_owner(&mut watcher, |owner| owner != unique && !owner.is_empty()),
                    "the name was not taken"
                );
                drop(telling);
                // Re-executed once nobody holds it: a new connection, as
                // systemd's after `daemon-reexec`, asks for it as before.
                assert!(
                    next_owner(&mut watcher, str::is_empty),
                    "the name was not let go"
                );
                drop(manager);
                let mut again = Connection::open(&address, PATIENCE).expect("the bus");
                assert_eq!(
                    again
                        .request_name(
                            NAME,
                            ALLOW_REPLACEMENT | REPLACE_EXISTING | DO_NOT_QUEUE,
                            PATIENCE
                        )
                        .expect("the name"),
                    PRIMARY_OWNER
                );
                (again.unique_name().to_string(), again)
            }
        });
        Self {
            bus,
            manager: unique,
            told,
            reexecuted,
        }
    }

    /// Its bus, and its pipe as this process opens it again.
    fn place(&self) -> Place {
        Place {
            bus: self.bus.address().to_owned(),
            until: PathBuf::from(format!("/proc/self/fd/{}", self.told.as_raw_fd())),
        }
    }
}

/// Whether, within [`PATIENCE`], the bus says on `watcher` -- listening
/// to the changes of the name's owner -- that its owner now is one for
/// which `sought` holds ("" for none).
fn next_owner(watcher: &mut Connection, sought: impl Fn(&str) -> bool) -> bool {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let Some(message) = watcher.receive(left).expect("received") else {
            return false;
        };
        if let Some(Argument::Text(now)) = message.argument(2)
            && sought(now)
        {
            return true;
        }
    }
}

/// The rule of the bus's word of a change of systemd's name's owner.
fn changes_of_the_name() -> MatchRule {
    MatchRule::new()
        .kind(Kind::Signal)
        .sender(DRIVER.word())
        .and_then(|rule| rule.member("NameOwnerChanged"))
        .and_then(|rule| rule.argument(0, SYSTEMD))
        .expect("a rule")
}

/// The name taken on the bus at `place`, held until `place`'s FIFO is
/// ended, and let go: the owner before, the program's own unique name,
/// and the next owner the bus names, each said as it is learnt.
#[expect(
    clippy::print_stdout,
    reason = "the program's word that it holds the name, let go of it and who holds it next, which the claim reads from the test's output (CONTRIBUTING.md §6b)"
)]
fn taken_and_let_go(place: &Place) -> (String, String, String) {
    let mut connection = Connection::open(&place.bus, PATIENCE).expect("the bus");
    let own = connection.unique_name().to_string();
    let before = connection
        .name_owner(SYSTEMD, PATIENCE)
        .expect("asked")
        .map_or_else(String::new, |owner| owner.to_string());
    let taken = connection
        .request_name(NAME, REPLACE_EXISTING | DO_NOT_QUEUE, PATIENCE)
        .expect("asked");
    assert_eq!(taken, PRIMARY_OWNER, "the name was not handed over");
    println!("impostor: held by {own} in place of {before}");
    told(&place.until);
    connection
        .add_match(&changes_of_the_name(), PATIENCE)
        .expect("listened");
    let release = Message::method_call(BUS_PATH, "ReleaseName")
        .and_then(|call| call.with_interface(DRIVER))
        .and_then(|call| call.with_destination(DRIVER.word()))
        .and_then(|call| call.with_body(vec![SYSTEMD.into()]))
        .expect("a call");
    connection.call(&release, PATIENCE).expect("let go");
    println!("impostor: let go");
    let deadline = Instant::now() + PATIENCE;
    let after = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let message = connection
            .receive(left)
            .expect("received")
            .expect("the bus's word of the name's next owner");
        if let Some(Argument::Text(now)) = message.argument(2)
            && !now.is_empty()
        {
            break now.to_owned();
        }
    };
    println!("impostor: held next by {after}");
    (before, own, after)
}

/// Waits until the FIFO -- or pipe -- at `until` is closed by its writer.
fn told(until: &Path) {
    let mut rest = Vec::new();
    File::open(until)
        .and_then(|mut fifo| fifo.read_to_end(&mut rest))
        .expect("told by the FIFO");
}

#[test]
fn a_program_of_the_person_s_holds_systemd_s_name_until_told_and_lets_it_go() {
    let place = handed(|name| std::env::var(name).ok());
    let played = place.is_none().then(Played::start);
    let place = place
        .or_else(|| played.as_ref().map(Played::place))
        .expect("a place");
    let (before, own, after) = taken_and_let_go(&place);
    // Taken from the manager, and held next by another than the program.
    assert!(before.starts_with(":1."), "{before}");
    assert_ne!(own, before);
    assert_ne!(after, own);
    if let Some(played) = played {
        assert_eq!(before, played.manager);
        let (reexecuted, _held) = played.reexecuted.join().expect("the manager");
        assert_eq!(after, reexecuted, "held next by the manager re-executed");
    }
}

/// The place is the claim's where both variables name it, and played here
/// where either is missing.
#[test]
fn the_place_is_handed_by_both_variables_or_played() {
    let both = |name: &str| Some(format!("{name}-value"));
    assert_eq!(
        handed(both),
        Some(Place {
            bus: format!("{BUS}-value"),
            until: PathBuf::from(format!("{UNTIL}-value")),
        })
    );
    assert_eq!(handed(|name: &str| (name == BUS).then(String::new)), None);
    assert_eq!(handed(|name: &str| (name == UNTIL).then(String::new)), None);
}
