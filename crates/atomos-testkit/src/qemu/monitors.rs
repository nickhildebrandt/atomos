// SPDX-License-Identifier: Apache-2.0

//! The monitors on a machine's virtio GPU, told it over the bus QEMU's
//! D-Bus display joins ([`atomos_qemu::machine::Monitors`]): a bus of the
//! test's own at the socket the description names, served before QEMU
//! starts; QEMU's name on it heard as QEMU joins; and each monitor told
//! the console of its head, `org.qemu.Display1.Console.SetUIInfo` -- its
//! size in millimetres, its place, its pixels -- which QEMU 10.0 makes the
//! head's EDID of and tells the GPU's driver of as a change of its
//! display (`virtio_gpu_ui_info`): before the machine runs, the
//! monitors its firmware and kernel find; while it runs, a monitor
//! plugged in. The interface is QEMU's `ui/dbus-display1.xml`, as QEMU
//! 10.0.13 introspects it (`SetUIInfo(q width_mm, q height_mm, i xoff,
//! i yoff, u width, u height)`, read on a build VM on 2026-12-25).
//!
//! **Heard, not looked for.** The test's connection asks the bus for
//! `NameOwnerChanged` of QEMU's name before QEMU starts, so that QEMU
//! joining is a signal that comes, never a question asked again.

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_dbus::connection::Connection;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::BUS;
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_qemu::machine::{self, Monitor, Start};
use atomos_qemu::monitor::Qmp;

use crate::bus::{Bus, Configuration};
use crate::timeout::Timeout;

/// The name QEMU's D-Bus display owns on its bus: its standard's
/// namespace itself, as BlueZ's service owns `org.bluez`.
const QEMU: ReverseDomainName = ReverseDomainName::standard(Standard::Qemu, "org.qemu");

/// The interface of each console of QEMU's D-Bus display.
const CONSOLE: ReverseDomainName =
    ReverseDomainName::standard(Standard::Qemu, "org.qemu.Display1.Console");

/// The bus a machine's D-Bus display joins, and the test's connection to
/// it, which tells QEMU the monitors. The connection is dropped before
/// the bus.
#[derive(Debug)]
pub(super) struct MonitorBus {
    connection: Connection,
    _bus: Bus,
}

impl MonitorBus {
    /// The bus served at `socket`, an address this process binds
    /// ([`Bus::at`]), as a person's session bus is -- QEMU owns its name
    /// as any client may there -- and the test's connection on it, told
    /// of QEMU's name as its owner changes.
    ///
    /// # Panics
    ///
    /// Where the bus cannot be served, or takes no rule.
    pub(super) fn serving(socket: &Path) -> Self {
        let bus = Bus::at(socket, Configuration::session());
        let mut connection = bus.connect();
        let joining = MatchRule::new()
            .kind(Kind::Signal)
            .sender(BUS.word())
            .and_then(|rule| rule.member("NameOwnerChanged"))
            .and_then(|rule| rule.argument(0, QEMU.word()))
            .expect("a rule of names that are names");
        let added = connection.add_match(&joining, Timeout::Answer.duration());
        added.unwrap_or_else(|error| panic!("no rule: {}", atomos_error::said(&error)));
        Self {
            connection,
            _bus: bus,
        }
    }

    /// Waits until QEMU, the process `qemu`, has joined the bus and owns
    /// its name, within `patience`; where it has not, its process says
    /// whether it ended first.
    ///
    /// # Panics
    ///
    /// Where QEMU ended first, or did not join in time.
    pub(super) fn joined(&mut self, qemu: u32, patience: Duration) {
        let deadline = Instant::now() + patience;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let heard = self.connection.receive(left);
            match heard.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))) {
                Some(heard) if owned(&heard) => return,
                Some(_) => {}
                None => {
                    let ended = crate::listening::ended(qemu);
                    assert!(!ended, "QEMU ended before its display joined its bus");
                    panic!("QEMU did not join its bus in {patience:?}");
                }
            }
        }
    }

    /// `monitor` told the head `head` of the GPU, in place of what was
    /// there: QEMU's answer waited for within [`Timeout::Answer`].
    ///
    /// # Panics
    ///
    /// Where QEMU refuses it or does not answer.
    pub(super) fn told(&mut self, head: usize, monitor: &Monitor) {
        let call = set_ui_info(head, monitor);
        let answered = self.connection.call(&call, Timeout::Answer.duration());
        answered.unwrap_or_else(|error| panic!("head {head}: {}", atomos_error::said(&error)));
    }
}

impl super::Machine {
    /// Given its monitors where it was `described` with some, its QEMU
    /// held before its first instruction ([`machine::Machine::arguments`]):
    /// each told its head once QEMU has joined their bus -- waited for
    /// within [`Timeout::Start`], a liveness bound, as QEMU joins while it
    /// makes its display -- and the machine let run where it was described
    /// running. Nothing where it has no bus. Told of a machine already
    /// started, so that one that fails here is stopped as any other is.
    ///
    /// # Panics
    ///
    /// As [`MonitorBus::joined`] and [`MonitorBus::told`]; where QEMU does
    /// not let the machine run.
    pub(super) fn given_its_monitors(&mut self, described: &machine::Machine) {
        let Some(bus) = self.monitors.as_mut() else {
            return;
        };
        bus.joined(self.launched.pid(), Timeout::Start.duration());
        // Its bus is its monitors': where it has one, it has them.
        let plugged = described
            .monitors
            .iter()
            .flat_map(|monitors| &monitors.plugged);
        for (head, monitor) in plugged.enumerate() {
            bus.told(head, monitor);
        }
        if described.start == Start::Running {
            let run = Qmp::connect(self.launched.monitor())
                .and_then(|mut qmp| qmp.execute(r#"{"execute":"cont"}"#));
            run.unwrap_or_else(|error| panic!("not let run: {}", atomos_error::said(&error)));
        }
    }
}

/// Whether `heard` says QEMU now owns its name: `NameOwnerChanged` of
/// it, its new owner a connection.
fn owned(heard: &Message) -> bool {
    heard
        .member()
        .is_some_and(|member| *member == "NameOwnerChanged")
        && matches!(
            heard.body(),
            Ok([Value::String(name), _, Value::String(owner)])
                if name == QEMU.word() && !owner.is_empty()
        )
}

/// `org.qemu.Display1.Console.SetUIInfo` of the console of head `head`,
/// saying `monitor`: its size in millimetres, its place, and its pixels.
/// The place is none: QEMU hands it the guest as the head's suggested
/// corner, and a compositor lays its monitors out by its own rule. QEMU
/// numbers its consoles in the order of the graphic devices' heads, and a
/// machine's virtio GPU is its one.
fn set_ui_info(head: usize, monitor: &Monitor) -> Message {
    Message::method_call(&format!("/org/qemu/Display1/Console_{head}"), "SetUIInfo")
        .and_then(|call| call.with_interface(CONSOLE))
        .and_then(|call| call.with_destination(QEMU.word()))
        .and_then(|call| {
            call.with_body(vec![
                Value::Uint16(monitor.millimetres.0),
                Value::Uint16(monitor.millimetres.1),
                Value::Int32(0),
                Value::Int32(0),
                Value::Uint32(monitor.pixels.0),
                Value::Uint32(monitor.pixels.1),
            ])
        })
        .expect("a call of names that are names")
}

#[cfg(test)]
pub(super) mod tests {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::sync::mpsc;
    use std::thread::JoinHandle;
    use std::time::Duration;

    use atomos_dbus::address::Address;
    use atomos_dbus::connection::Connection;
    use atomos_dbus::message::Message;
    use atomos_dbus::value::Value;
    use atomos_qemu::machine::{Display, Monitor, Monitors, Start};

    use super::{CONSOLE, MonitorBus, QEMU};
    use crate::qemu::described;
    use crate::qemu::tests::{ended_at_once, ended_before_its_line};
    use crate::timeout::Timeout;

    /// A directory of the test's own for the monitors' bus and QMP: a
    /// shallow one (§5d rule 31), as the bus, the stand-in of QEMU and the
    /// harness's QMP client each reach a socket there by its path.
    fn shallow() -> crate::shallow::Directory {
        crate::shallow::directory("monitors").expect("a directory of the test's own")
    }

    /// A monitor whose density asks for a scale of 1.5 at a desk.
    pub(in crate::qemu) const DENSE: Monitor = Monitor {
        pixels: (1920, 1200),
        millimetres: (300, 190),
    };

    /// A monitor of 93 pixels an inch: a scale of 1.
    const PLAIN: Monitor = Monitor {
        pixels: (1920, 1200),
        millimetres: (520, 330),
    };

    /// What a stand-in heard: each `SetUIInfo` of a console it was told,
    /// its object's path and its body, in order; and its thread, which
    /// ends once the bus is gone.
    pub(in crate::qemu) type Heard = (mpsc::Receiver<(String, Vec<Value>)>, JoinHandle<()>);

    /// A stand-in for QEMU's D-Bus display on the bus at `address`: it
    /// owns QEMU's name, then answers every call as QEMU 10.0 answers
    /// `SetUIInfo` -- with nothing -- and says each `SetUIInfo` of a
    /// console it was told, until the bus is gone.
    pub(in crate::qemu) fn qemu(address: &str) -> Heard {
        let mut connection =
            Connection::open(address, Timeout::Answer.duration()).expect("the bus, open");
        let (told, heard) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let _ = connection.request_name(QEMU, 0, Timeout::Answer.duration());
            while let Ok(Some(call)) = connection.receive(Timeout::Answer.duration()) {
                let answer = Message::method_return(&call);
                let Ok(answer) = answer else { continue };
                let _ = connection.send(&answer, Timeout::Answer.duration());
                let interface = call.interface().map_or_default(ToString::to_string);
                let member = call.member().map_or_default(ToString::to_string);
                let path = call.path().map_or_default(ToString::to_string);
                let body = call.body().map_or_default(<[Value]>::to_vec);
                let _ = told.send((format!("{interface}.{member} {path}"), body));
            }
        });
        (heard, thread)
    }

    /// The call of `SetUIInfo` to the console of head `head`, as a
    /// stand-in says it heard it.
    pub(in crate::qemu) fn console(head: usize) -> String {
        format!("{CONSOLE}.SetUIInfo /org/qemu/Display1/Console_{head}")
    }

    /// The body `SetUIInfo` says `monitor` with.
    pub(in crate::qemu) fn said(monitor: Monitor) -> Vec<Value> {
        vec![
            Value::Uint16(monitor.millimetres.0),
            Value::Uint16(monitor.millimetres.1),
            Value::Int32(0),
            Value::Int32(0),
            Value::Uint32(monitor.pixels.0),
            Value::Uint32(monitor.pixels.1),
        ]
    }

    /// A stand-in for QEMU's QMP at a socket in `directory`, for
    /// `clients` connections one after the other: it greets each, answers
    /// every command with an empty return, and sends each command to the
    /// returned receiver; its thread ends with the last connection.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    pub(in crate::qemu) fn qmp(
        directory: &Path,
        clients: usize,
    ) -> (PathBuf, mpsc::Receiver<String>, JoinHandle<()>) {
        let socket = directory.join("qmp.sock");
        let listener = UnixListener::bind(&socket).expect("a socket of the test's own");
        let (told, heard) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            for _ in 0..clients {
                let (stream, _) = listener.accept().expect("QMP's client");
                let mut writer = stream.try_clone().expect("its writing half");
                let greeting = b"{\"QMP\": {\"version\": {}, \"capabilities\": []}}\n";
                writer.write_all(greeting).expect("greeted");
                for line in BufReader::new(stream).lines().map_while(Result::ok) {
                    let _ = told.send(line);
                    writer.write_all(b"{\"return\": {}}\n").expect("answered");
                }
            }
        });
        (socket, heard, thread)
    }

    #[test]
    fn each_monitor_is_told_its_head_once_qemu_joined_and_the_machine_runs() {
        // Requirement: a machine's monitors reach its virtio GPU before it
        // runs: QEMU's joining heard, each monitor told the console of its
        // head as QEMU's D-Bus display takes it, then `cont`. Technique:
        // state transition (held, told, running) against a stand-in of
        // QEMU's interface. Oracle: QEMU 10.0.13's `SetUIInfo(qqiiuu)` on
        // `/org/qemu/Display1/Console_<head>`, introspected on a build VM.
        let directory = shallow();
        let bus = MonitorBus::serving(&directory.path().join("display.bus"));
        let (told, standing_in) =
            qemu(&Address::of_socket(&directory.path().join("display.bus")).to_string());
        let (_, commands, answering) = qmp(directory.path(), 1);
        let described = atomos_qemu::machine::Machine {
            display: Display::VirtioVga,
            monitors: Some(Monitors {
                bus: directory.path().join("display.bus"),
                plugged: vec![DENSE, PLAIN],
            }),
            ..described(directory.path())
        };
        let mut machine = ended_before_its_line(directory.path(), "");
        machine.monitors = Some(bus);
        machine.given_its_monitors(&described);
        assert_eq!(
            told.recv_timeout(Timeout::Answer.duration()).ok(),
            Some((console(0), said(DENSE)))
        );
        assert_eq!(
            told.recv_timeout(Timeout::Answer.duration()).ok(),
            Some((console(1), said(PLAIN)))
        );
        for command in [r#"{"execute":"qmp_capabilities"}"#, r#"{"execute":"cont"}"#] {
            assert_eq!(
                commands.recv_timeout(Timeout::Answer.duration()).ok(),
                Some(command.to_owned())
            );
        }
        // A monitor plugged in while it runs.
        machine.plug(0, &PLAIN);
        assert_eq!(
            told.recv_timeout(Timeout::Answer.duration()).ok(),
            Some((console(0), said(PLAIN)))
        );
        drop(machine);
        standing_in.join().expect("the stand-in of QEMU's display");
        answering.join().expect("the stand-in of QMP");
    }

    #[test]
    fn a_machine_described_held_stays_held_once_its_monitors_are_told() {
        // Requirement: `Start::Held` holds a machine with monitors too:
        // they are told, and nothing lets it run. Technique: partition
        // (held against running). Oracle: no QMP connection is made.
        let directory = shallow();
        let bus = MonitorBus::serving(&directory.path().join("display.bus"));
        let (told, standing_in) =
            qemu(&Address::of_socket(&directory.path().join("display.bus")).to_string());
        let described = atomos_qemu::machine::Machine {
            display: Display::VirtioVga,
            monitors: Some(Monitors {
                bus: directory.path().join("display.bus"),
                plugged: vec![DENSE],
            }),
            start: Start::Held,
            ..described(directory.path())
        };
        // No QMP to let it run: a machine let run would fail to be.
        let mut machine = ended_before_its_line(directory.path(), "");
        machine.monitors = Some(bus);
        machine.given_its_monitors(&described);
        assert_eq!(
            told.recv_timeout(Timeout::Answer.duration()).ok(),
            Some((console(0), said(DENSE)))
        );
        drop(machine);
        standing_in.join().expect("the stand-in of QEMU's display");
    }

    #[test]
    fn a_machine_without_monitors_is_given_none_and_left_as_it_started() {
        // Requirement: a machine described without monitors has no bus,
        // and nothing is told or let run -- it was never held for them.
        // Technique: partition (no monitors). Oracle: no QMP to let it run
        // is there, and asking it would fail.
        let directory = shallow();
        let mut machine = ended_before_its_line(directory.path(), "");
        machine.given_its_monitors(&described(directory.path()));
        assert!(machine.monitors.is_none());
    }

    #[test]
    fn what_else_the_test_s_connection_hears_is_passed_over_until_qemu_joins() {
        // Requirement: QEMU's joining is the one thing waited for: a
        // message from anyone else, while QEMU is not there, is passed
        // over. Technique: state transition (a stranger's signal, then
        // QEMU's name owned). Oracle: the wait ends once QEMU owns its
        // name, and the stranger's signal was read before.
        let directory = shallow();
        let socket = directory.path().join("display.bus");
        let address = Address::of_socket(&socket).to_string();
        let mut bus = MonitorBus::serving(&socket);
        let mut stranger =
            Connection::open(&address, Timeout::Answer.duration()).expect("the bus, open");
        let signal = Message::signal("/stranger", atomos_namespace::name!("Stranger"), "Said")
            .and_then(|signal| signal.with_destination(bus.connection.unique_name().as_ref()))
            .expect("a signal");
        let sent = stranger.send(&signal, Timeout::Answer.duration());
        sent.expect("the stranger's signal, sent");
        let (_told, standing_in) = qemu(&address);
        bus.joined(std::process::id(), Timeout::Answer.duration());
        assert!(!bus.connection.pending());
        drop(bus);
        standing_in.join().expect("the stand-in of QEMU's display");
    }

    #[test]
    #[should_panic(expected = "QEMU ended before its display joined its bus")]
    fn qemu_that_ended_before_it_joined_is_said_to_have_ended() {
        // Requirement: a QEMU that ended is said so, not taken for a slow
        // one. Technique: state transition (ended, never joined). Oracle:
        // the panic's message.
        let directory = shallow();
        let mut bus = MonitorBus::serving(&directory.path().join("display.bus"));
        let mut qemu = ended_at_once();
        let _ = qemu.wait();
        bus.joined(qemu.id(), Duration::ZERO);
    }

    #[test]
    #[should_panic(expected = "QEMU did not join its bus in 0ns")]
    fn qemu_that_never_joins_is_said_to_once_its_patience_is_out() {
        // Requirement: a wait for QEMU is bounded. Technique: boundary
        // (no patience, nothing on the bus, a QEMU that runs: this test's
        // own process). Oracle: the panic's message names the patience.
        let directory = shallow();
        let mut bus = MonitorBus::serving(&directory.path().join("display.bus"));
        bus.joined(std::process::id(), Duration::ZERO);
    }

    #[test]
    #[should_panic(expected = "head 3: ")]
    fn a_monitor_nobody_takes_is_said_by_its_head() {
        // Requirement: a monitor QEMU does not take fails the test where
        // it is told. Technique: error guessing (no QEMU on the bus).
        // Oracle: the bus refuses a call to a name nobody owns, and the
        // panic names the head.
        let directory = shallow();
        let mut bus = MonitorBus::serving(&directory.path().join("display.bus"));
        bus.told(3, &DENSE);
    }

    /// A USB device plugged in as a person plugs one in, as a monitor is
    /// while the machine runs ([`crate::qemu::Machine::plug_usb`], decision
    /// 0310's QEMU world).
    mod plugged {
        use atomos_qemu::monitor;

        use super::ended_before_its_line;

        #[test]
        fn a_usb_device_plugged_into_a_machine_whose_qemu_ended_is_said_to_fail() {
            // Verifies: decision 0310's QEMU world. Technique: error guessing
            // -- the machine's monitor gone. Oracle: QMP's socket refuses.
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let machine = ended_before_its_line(temporary.path(), "");
            let medium = temporary.path().join("stick.img");
            assert!(
                machine
                    .plug_usb("kbd", monitor::UsbDevice::Keyboard)
                    .is_err()
            );
            assert!(
                machine
                    .plug_usb("stick", monitor::UsbDevice::Storage { medium: &medium })
                    .is_err()
            );
        }
    }
}
