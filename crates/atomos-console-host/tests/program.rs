// SPDX-License-Identifier: GPL-3.0-or-later

//! The program, `atomos-console-host`, and its way of serving
//! (`service::served`): it serves on the session bus it is told of, the
//! person's manager anchored on the system bus, ends with the bus, and says
//! why where it cannot serve. The program hands its way the system bus at
//! its fixed place, which no test reaches (CONTRIBUTING §7): what needs
//! the system bus is held of `service::served`, handed a bus of the test's
//! own, and the program itself only where it ends before the system bus.

/// The service manager of the test's own; the world of the service's
/// tests is not needed here.
#[path = "common/systemd.rs"]
mod systemd;

use std::sync::mpsc;

use atomos_console_host::inspect::Kernel;
use atomos_console_host::service::{self, Settings};
use atomos_console_model::interface;
use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::Message;
use atomos_dbus::specified;
use atomos_journal::message::console_host::{CONSOLE_HOST_CALL_REFUSED, CONSOLE_HOST_ENDED};
use atomos_journal::{Priority, Recorded, Sending};
use atomos_testkit::bus::Bus;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use atomos_testkit::user_manager::SystemManager;

use systemd::{Fault, SYSTEMD, State, Systemd, owner_until};

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-console-host");

/// Whether `said`, the program's standard error, is the one entry of its
/// end, at error priority, as a stream shows it -- `<3>[name] text` --
/// naming `data`.
fn ended_saying(said: &str, data: &str) -> bool {
    said.lines().count() == 1
        && said.starts_with(&format!("<3>[{}] ", CONSOLE_HOST_ENDED.name))
        && said.contains(data)
}

#[test]
fn without_a_session_bus_it_says_so() {
    // Neither named nor in a runtime directory.
    let output = Run::new(PROGRAM)
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .env_remove("XDG_RUNTIME_DIR")
        .output()
        .expect("it ran");
    assert_eq!(output.status.code(), Some(1));
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(
        ended_saying(
            &said,
            "neither DBUS_SESSION_BUS_ADDRESS nor XDG_RUNTIME_DIR names the session bus"
        ),
        "{said}"
    );
}

#[test]
fn a_bus_it_cannot_reach_ends_it_with_the_reason() {
    // A bus that was, its socket's file left and nobody listening.
    let mut bus = Bus::start("console-host-gone");
    bus.stop();
    let output = Run::new(PROGRAM)
        .env("DBUS_SESSION_BUS_ADDRESS", bus.address())
        .output()
        .expect("it ran");
    assert_eq!(output.status.code(), Some(1));
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(
        ended_saying(&said, "the session bus failed: the bus at "),
        "{said}"
    );
}

/// The service served apart, on a thread of its own, as the program
/// serves it: on the session bus at `session`, the person's manager
/// anchored on the system bus at `system` -- the test's, where the program
/// hands it the fixed place.
struct Serving {
    /// What it returned, once it ended.
    ended: mpsc::Receiver<Result<(), service::Error>>,
    /// What it said, as it said it.
    said: mpsc::Receiver<Recorded>,
}

impl Serving {
    /// The service started on `session` and `system`.
    fn on(session: &str, system: &str) -> Self {
        let addresses = (session.to_owned(), system.to_owned());
        let settings = Settings {
            shell: "/bin/sh".into(),
            kernel: Kernel::default(),
            idle: service::IDLE,
        };
        let (told, said) = mpsc::channel();
        let (returned, ended) = mpsc::channel();
        std::thread::spawn(move || {
            let mut journal = Sending(told);
            let served = service::served((&addresses.0, &addresses.1), &settings, &mut journal);
            // The test waits for it, or has failed and gone.
            let _sent = returned.send(served);
        });
        Self { ended, said }
    }

    /// What it returned, once it ended within the time a start takes, and
    /// what it said.
    fn ended(self) -> (Result<(), service::Error>, Vec<Recorded>) {
        let ended = self
            .ended
            .recv_timeout(Timeout::Start.duration())
            .expect("it ends with its bus");
        (ended, self.said.try_iter().collect())
    }
}

#[test]
fn a_session_that_ends_while_it_starts_ends_it_normally() {
    let mut bus = Bus::start("console-host-starting");
    let systemd = Systemd::start(
        bus.address(),
        State {
            fault: Fault::Deaf,
            ..State::default()
        },
    );
    let system = SystemManager::played("console-host-starting");
    let mut client = Connection::open(bus.address(), Timeout::Answer.duration()).expect("a client");
    let serving = Serving::on(bus.address(), system.address());
    // Its name taken, it waits for the manager's answer to `Subscribe`,
    // which never comes; the session ends meanwhile.
    assert!(
        owner_until(
            &mut client,
            interface::NAME.word(),
            true,
            Timeout::Start.duration()
        ),
        "it took no name"
    );
    bus.stop();
    drop(systemd);
    let (ended, said) = serving.ended();
    assert!(ended.is_ok(), "{ended:?}");
    assert!(said.is_empty(), "{said:?}");
}

#[test]
fn it_serves_until_the_bus_ends() {
    let mut bus = Bus::start("console-host-serves");
    let systemd = Systemd::start(bus.address(), State::default());
    let system = SystemManager::played("console-host-serves");
    let mut client = Connection::open(bus.address(), Timeout::Answer.duration()).expect("a client");
    let serving = Serving::on(bus.address(), system.address());
    assert!(
        owner_until(
            &mut client,
            interface::NAME.word(),
            true,
            Timeout::Start.duration()
        ),
        "it took no name"
    );
    // It serves: a call of its own is answered only from its loop, once it
    // subscribed to the manager and took up the shells running -- neither
    // its name, taken first, nor Peer's Ping, which its connection answers
    // wherever the service is, says so.
    let unheard = Message::method_call("/", "Unheard")
        .and_then(|call| call.with_destination(interface::NAME.word()))
        .expect("a call");
    assert!(matches!(
        client.call(&unheard, Timeout::Answer.duration()),
        Err(connection::Error::Refused { name, .. }) if name == specified::UNKNOWN_METHOD.word()
    ));
    // The session ends: the bus with it, and the service, normally.
    drop(systemd);
    bus.stop();
    let (ended, said) = serving.ended();
    assert!(ended.is_ok(), "{ended:?}");
    // Nothing but the call it refused.
    let said: Vec<(Priority, Option<&str>, &str)> = said
        .iter()
        .map(|entry| {
            (
                entry.priority,
                entry.message.map(|message| message.name),
                entry.text.as_str(),
            )
        })
        .collect();
    assert_eq!(
        said,
        [(
            Priority::Notice,
            Some(CONSOLE_HOST_CALL_REFUSED.name),
            "refused Unheard: there is no method \"Unheard\" here"
        )]
    );
}

#[test]
fn a_manager_that_lets_go_of_systemd_s_name_once_anchored_is_still_asked_by_its_own() {
    // The manager anchored is asked by its unique name, which it keeps
    // while it lives: it lets go of systemd's name as it answers
    // `Subscribe`, and the service takes up its shells from it all the
    // same, and serves.
    let mut bus = Bus::start("console-host-leaving");
    let systemd = Systemd::start(
        bus.address(),
        State {
            fault: Fault::Leaving,
            ..State::default()
        },
    );
    let system = SystemManager::played("console-host-leaving");
    let serving = Serving::on(bus.address(), system.address());
    // The session's side: the service watched taking its name and serving
    // while the manager lets go of systemd's, and the session then ended
    // -- the bus with it, and the service.
    let mut client = Connection::open(bus.address(), Timeout::Answer.duration()).expect("a client");
    assert!(
        owner_until(
            &mut client,
            interface::NAME.word(),
            true,
            Timeout::Start.duration()
        ),
        "it took no name"
    );
    let ping = Message::method_call("/", interface::PING)
        .and_then(|call| call.with_interface(specified::PEER))
        .and_then(|call| call.with_destination(interface::NAME.word()))
        .expect("a call");
    assert!(
        client.call(&ping, Timeout::Answer.duration()).is_ok(),
        "it serves"
    );
    assert!(
        owner_until(&mut client, SYSTEMD, false, Timeout::Answer.duration()),
        "the manager let go of systemd's name"
    );
    drop(systemd);
    bus.stop();
    let (ended, said) = serving.ended();
    assert!(ended.is_ok(), "{ended:?}");
    assert!(said.is_empty(), "{said:?}");
}

#[test]
fn a_holder_of_systemd_s_name_pid_1_does_not_name_ends_it_with_the_impostor_s_word() {
    // attack-r19-1: another program of the person's holds systemd's name on
    // the session bus; the system's manager names another process the main
    // process of user@<uid>.service. The service asks it nothing, and says
    // why.
    let mut bus = Bus::start("console-host-impostor");
    let systemd = Systemd::start(bus.address(), State::default());
    let system = SystemManager::played("console-host-impostor");
    system.names(1);
    let (ended, said) = Serving::on(bus.address(), system.address()).ended();
    let refused = atomos_error::said(&ended.expect_err("refused"));
    assert!(
        refused.starts_with(
            "the service manager could not be followed: the person's service manager was not \
             anchored: "
        ) && refused.contains(
            "holding systemd's name, is not process 1, which the system's manager runs as user@"
        ),
        "{refused}"
    );
    assert!(said.is_empty(), "{said:?}");
    assert!(
        systemd.state.lock().expect("the state").started.is_empty(),
        "nothing was started"
    );
    drop(systemd);
    bus.stop();
}

#[test]
fn a_system_bus_it_cannot_reach_ends_it_with_the_reason() {
    let mut bus = Bus::start("console-host-no-system");
    let systemd = Systemd::start(bus.address(), State::default());
    // A system bus that was, its socket's file left and nobody listening.
    let mut gone = Bus::start("console-host-no-system-bus");
    gone.stop();
    let (ended, said) = Serving::on(bus.address(), gone.address()).ended();
    let refused = atomos_error::said(&ended.expect_err("refused"));
    assert!(
        refused.starts_with("the system bus could not be reached: "),
        "{refused}"
    );
    assert!(said.is_empty(), "{said:?}");
    drop(systemd);
    bus.stop();
}
