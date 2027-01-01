// SPDX-License-Identifier: Apache-2.0

//! `wifi`: the machine's Wi-Fi is associated by SAE -- WPA3-Personal
//! alone, as the cryptography standard of 2026-12-13 has an atomos network
//! (`docs/boot/testd.md`'s access point; roadmap M22.33; decision 0263).
//!
//! Each wireless interface of the machine (`/sys/class/net/<name>/wireless`)
//! is asked of `wpa_supplicant` over the system bus, as the configuration's
//! expectations ask it (`networks:wifi_sae_agreed/`): its object by
//! `GetInterface`, and that object's `CurrentAuthMode`, the key management
//! the supplicant agreed -- `SAE` or `FT-SAE`, or `SAE-EXT-KEY` and
//! `FT-SAE-EXT-KEY` where both ends agreed SAE's group-dependent hash
//! (IEEE 802.11-2024, AKM suites 24 and 25); `INACTIVE` before an
//! association. The supplicant's control socket is not the way: it answers
//! a client in the client's `/tmp`, which the supplicant's unit does not
//! share.
//!
//! An interface holds when it agreed a key management of SAE's, and fails
//! when it agreed any other. A machine with no wireless interface, no bus,
//! no supplicant, or no interface under its control or associated, is
//! unmet: no network is configured to ask about. Hash-to-element and
//! protected management frames are not among the supplicant's properties,
//! and are not asked.

use std::time::Duration;

use atomos_dbus::address::Address;
use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::Message;
use atomos_namespace::{ReverseDomainName, Standard};

use crate::command::Settings;
use crate::machine::Machine;
use crate::record::{Measure, Record, Unit, Verdict};

/// The claim's word.
pub const CLAIM: &str = "wifi";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 2] = ["M22.33", "0263"];

/// The system bus's socket, under the machine's root.
pub const BUS: &str = "/run/dbus/system_bus_socket";

/// `wpa_supplicant`'s name on the bus, and its root object's interface.
pub const SUPPLICANT: ReverseDomainName =
    ReverseDomainName::standard(Standard::WpaSupplicant, "fi.w1.wpa_supplicant1");

/// `wpa_supplicant`'s root object.
pub const SUPPLICANT_PATH: &str = "/fi/w1/wpa_supplicant1";

/// The interface of one of its network interfaces' objects.
pub const INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::WpaSupplicant, "fi.w1.wpa_supplicant1.Interface");

/// How long the bus and the supplicant are given to answer, on a machine.
pub const ANSWER: Duration = Duration::from_secs(2);

/// The key managements of SAE's, as the supplicant names them.
pub const SAE: [&str; 4] = ["SAE", "SAE-EXT-KEY", "FT-SAE", "FT-SAE-EXT-KEY"];

atomos_error::error! {
    /// Why an interface was not asked.
    #[derive(Debug)]
    enum Unasked {
        /// The supplicant does not know the interface, or did not answer.
        #[error("wpa_supplicant gave no object for it")]
        Object(#[source] connection::Error),
        /// The object's key management could not be read.
        #[error("its CurrentAuthMode was not read")]
        Mode(#[source] connection::Error),
        /// The question could not be made.
        #[error("the question to wpa_supplicant could not be made")]
        Made(#[from] atomos_dbus::message::Error),
        /// An answer of another shape than the method's.
        #[error("wpa_supplicant answered {0} with no {1}")]
        Shape(&'static str, &'static str),
    }
}

/// The machine's wireless interfaces, by their names.
fn wireless(machine: &Machine) -> Vec<String> {
    machine
        .names("/sys/class/net")
        .into_iter()
        .filter(|name| {
            machine
                .path(&format!("/sys/class/net/{name}/wireless"))
                .is_dir()
        })
        .collect()
}

/// The key management `interface` agreed, as the supplicant on `bus` says
/// within `patience` for each answer.
fn agreed(bus: &mut Connection, interface: &str, patience: Duration) -> Result<String, Unasked> {
    let get = Message::method_call(SUPPLICANT_PATH, "GetInterface")
        .and_then(|get| get.with_interface(SUPPLICANT))
        .and_then(|get| get.with_destination(SUPPLICANT.word()))
        .and_then(|get| get.with_body(vec![interface.into()]))?;
    let answer = bus.call(&get, patience).map_err(Unasked::Object)?;
    let path = answer
        .body()
        .ok()
        .and_then(|body| body.first())
        .and_then(|value| value.string_or_path())
        .map(str::to_owned)
        .ok_or(Unasked::Shape("GetInterface", "object path"))?;
    let mode = bus
        .property(
            SUPPLICANT.word(),
            &path,
            INTERFACE,
            "CurrentAuthMode",
            patience,
        )
        .map_err(Unasked::Mode)?;
    mode.string()
        .map(str::to_owned)
        .ok_or(Unasked::Shape("CurrentAuthMode", "string"))
}

/// What one interface's key management says of the claim.
fn judged(interface: &str, mode: &str) -> (Verdict, String) {
    if SAE.contains(&mode) {
        (Verdict::Held, format!("{interface} agreed {mode}"))
    } else if mode == "INACTIVE" || mode.is_empty() {
        (
            Verdict::Unmet,
            format!("{interface} is associated with no network ({mode:?})"),
        )
    } else {
        (
            Verdict::Failed,
            format!("{interface} agreed {mode}: not SAE"),
        )
    }
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, _settings: &Settings) -> Record {
    run_within(machine, ANSWER)
}

/// The claim asked of the machine, its bus and its supplicant given
/// `patience` for each answer: [`ANSWER`] on a machine; a test's own
/// bound in a test, whose supplicant is a thread of the test's that a
/// loaded test host may leave unrun for longer than a machine's supplicant
/// takes.
fn run_within(machine: &Machine, patience: Duration) -> Record {
    let mut record = Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict: Verdict::Unmet,
        measures: Vec::new(),
        evidence: Vec::new(),
    };
    let interfaces = wireless(machine);
    if interfaces.is_empty() {
        record
            .evidence
            .push("the machine has no wireless interface".to_owned());
        return record;
    }
    let address = Address::of_socket(&machine.path(BUS)).to_string();
    let mut bus = match Connection::open(&address, patience) {
        Ok(bus) => bus,
        Err(error) => {
            record.evidence.push(format!(
                "the system bus was not reached: {}",
                atomos_error::said(&error)
            ));
            return record;
        }
    };
    let mut verdicts = Vec::new();
    for interface in &interfaces {
        let (verdict, said) = match agreed(&mut bus, interface, patience) {
            Ok(mode) => judged(interface, &mode),
            Err(error) => (
                Verdict::Unmet,
                format!(
                    "{interface} was not asked: {}: no network is configured on it",
                    atomos_error::said(&error)
                ),
            ),
        };
        verdicts.push(verdict);
        record.evidence.push(said);
    }
    let held = verdicts
        .iter()
        .filter(|verdict| **verdict == Verdict::Held)
        .count();
    record.measures.push(Measure::new(
        "associated-by-sae",
        i64::try_from(held).unwrap_or(i64::MAX),
        Unit::Count,
    ));
    record.verdict = if verdicts.contains(&Verdict::Failed) {
        Verdict::Failed
    } else if held > 0 {
        Verdict::Held
    } else {
        Verdict::Unmet
    };
    record
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_dbus::connection::Connection;
    use atomos_dbus::message::{Kind, Message};
    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::specified::UNKNOWN_PROPERTY;
    use atomos_dbus::value::Value;
    use atomos_namespace::{ReverseDomainName, Standard};
    use atomos_testkit::bus::{Bus, Configuration};
    use atomos_testkit::timeout::Timeout;

    use super::{BUS, INTERFACE, SUPPLICANT, judged, run, run_within};
    use crate::command::Settings;
    use crate::machine::Machine;
    use crate::record::Verdict;

    /// How long the test's supplicant waits for a question, and the
    /// harness for each of its answers.
    const PATIENCE: Duration = Timeout::Answer.duration();

    /// What the test's supplicant answers about an interface.
    #[derive(Debug, Clone, Copy)]
    enum Answer {
        /// Its object, with this key management.
        Mode(&'static str),
        /// Its object, with a key management that is no string.
        Number,
        /// No object: `InterfaceUnknown`.
        Unknown,
        /// An object path that is not one.
        Shapeless,
    }

    /// A supplicant on `bus`, answering every question about the one
    /// interface as `answer` says, until `questions` have been asked.
    fn supplicant(bus: &Bus, answer: Answer, questions: usize) -> std::thread::JoinHandle<()> {
        let mut connection = Connection::open(bus.address(), PATIENCE).expect("connected");
        assert_eq!(
            connection
                .request_name(SUPPLICANT, 2 | 4, PATIENCE)
                .expect("the name"),
            1
        );
        std::thread::spawn(move || {
            let mut asked = 0;
            while asked < questions {
                // A question not asked within the patience ends the
                // supplicant, and the test at its join, rather than hanging it.
                let call = connection
                    .receive(PATIENCE)
                    .expect("the bus")
                    .expect("a question within the patience");
                if call.kind() != Kind::MethodCall {
                    continue;
                }
                asked += 1;
                let member = call.member().map_or_default(ToString::to_string);
                let reply = match (member.as_str(), answer) {
                    ("GetInterface", Answer::Unknown) => Message::error(
                        &call,
                        ReverseDomainName::standard(
                            Standard::WpaSupplicant,
                            "fi.w1.wpa_supplicant1.InterfaceUnknown",
                        ),
                        "wpa_supplicant knows nothing about this interface.",
                    ),
                    ("GetInterface", Answer::Shapeless) => Message::method_return(&call)
                        .and_then(|reply| reply.with_body(vec![7_u32.into()])),
                    ("GetInterface", _) => Message::method_return(&call).and_then(|reply| {
                        reply.with_body(vec![
                            ObjectPath::read("/fi/w1/wpa_supplicant1/Interfaces/0")
                                .expect("a path")
                                .into(),
                        ])
                    }),
                    // Only an interface with an object is asked its mode.
                    (_, answer) => {
                        assert_eq!(
                            call.body().expect("a body")[..2],
                            [INTERFACE.word().into(), "CurrentAuthMode".into()]
                        );
                        let mode: Value = match answer {
                            Answer::Mode(mode) => mode.into(),
                            _ => 1_u32.into(),
                        };
                        Message::method_return(&call)
                            .and_then(|reply| reply.with_body(vec![Value::Variant(Box::new(mode))]))
                    }
                };
                connection
                    .send(&reply.expect("a reply"), PATIENCE)
                    .expect("answered");
            }
        })
    }

    /// A machine with the wireless interface `wlan0` and its system bus at
    /// `bus`'s socket.
    fn machine(directory: &std::path::Path, bus: &Bus) -> Machine {
        let machine = Machine::under(directory);
        std::fs::create_dir_all(machine.path("/sys/class/net/wlan0/wireless")).expect("laid out");
        std::fs::create_dir_all(machine.path("/sys/class/net/home")).expect("laid out");
        std::fs::create_dir_all(machine.path("/run/dbus")).expect("laid out");
        std::os::unix::fs::symlink(bus.path(), machine.path(BUS)).expect("linked");
        machine
    }

    /// The machine's system bus, where only the supplicant's name may be
    /// owned, as on a machine.
    fn system_bus(topic: &str) -> Bus {
        Bus::configured(topic, Configuration::system().owning(SUPPLICANT.word()))
    }

    fn asked(answer: Answer, questions: usize) -> crate::record::Record {
        let bus = system_bus("wifi");
        let directory = atomos_testkit::shallow::directory("wifi").expect("a directory");
        let machine = machine(directory.path(), &bus);
        let answering = supplicant(&bus, answer, questions);
        let record = run_within(&machine, PATIENCE);
        answering.join().expect("answered");
        record
    }

    #[test]
    fn an_interface_that_agreed_sae_holds() {
        let record = asked(Answer::Mode("SAE"), 2);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(record.measures[0].value, 1);
        assert_eq!(record.evidence, ["wlan0 agreed SAE"]);
    }

    #[test]
    fn an_interface_that_agreed_anything_else_fails() {
        let record = asked(Answer::Mode("WPA2-PSK"), 2);
        assert_eq!(record.verdict, Verdict::Failed);
        assert_eq!(record.evidence, ["wlan0 agreed WPA2-PSK: not SAE"]);
    }

    #[test]
    fn an_interface_not_associated_or_unknown_or_answered_oddly_is_unmet() {
        let record = asked(Answer::Mode("INACTIVE"), 2);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            ["wlan0 is associated with no network (\"INACTIVE\")"]
        );
        let record = asked(Answer::Unknown, 1);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert!(
            record.evidence[0].starts_with(
                "wlan0 was not asked: wpa_supplicant gave no object for it: the call was refused as fi.w1.wpa_supplicant1.InterfaceUnknown"
            ),
            "{:?}",
            record.evidence
        );
        let record = asked(Answer::Shapeless, 1);
        assert_eq!(
            record.evidence,
            [
                "wlan0 was not asked: wpa_supplicant answered GetInterface with no object path: no network is configured on it"
            ]
        );
        let record = asked(Answer::Number, 2);
        assert_eq!(
            record.evidence,
            [
                "wlan0 was not asked: wpa_supplicant answered CurrentAuthMode with no string: no network is configured on it"
            ]
        );
    }

    #[test]
    fn a_property_the_supplicant_refuses_is_said() {
        let bus = system_bus("wifi-refused");
        let directory = atomos_testkit::shallow::directory("wifi").expect("a directory");
        let machine = machine(directory.path(), &bus);
        let mut connection = Connection::open(bus.address(), PATIENCE).expect("connected");
        connection
            .request_name(SUPPLICANT, 2 | 4, PATIENCE)
            .expect("the name");
        let answering = std::thread::spawn(move || {
            let mut asked = 0;
            while asked < 2 {
                // A question not asked within the patience ends the
                // supplicant, and the test at its join, rather than hanging it.
                let call = connection
                    .receive(PATIENCE)
                    .expect("the bus")
                    .expect("a question within the patience");
                if call.kind() != Kind::MethodCall {
                    continue;
                }
                asked += 1;
                let reply = if asked == 1 {
                    Message::method_return(&call).and_then(|reply| {
                        reply.with_body(vec![
                            ObjectPath::read("/fi/w1/wpa_supplicant1/Interfaces/0")
                                .expect("a path")
                                .into(),
                        ])
                    })
                } else {
                    Message::error(&call, UNKNOWN_PROPERTY, "none")
                };
                connection
                    .send(&reply.expect("a reply"), PATIENCE)
                    .expect("answered");
            }
        });
        let record = run_within(&machine, PATIENCE);
        answering.join().expect("answered");
        assert_eq!(record.verdict, Verdict::Unmet);
        assert!(
            record.evidence[0]
                .starts_with("wlan0 was not asked: its CurrentAuthMode was not read: "),
            "{:?}",
            record.evidence
        );
    }

    #[test]
    fn a_machine_without_wireless_or_without_a_bus_is_unmet() {
        let directory = atomos_testkit::shallow::directory("wifi").expect("a directory");
        let machine = Machine::under(directory.path());
        let record = run(&machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(record.evidence, ["the machine has no wireless interface"]);
        std::fs::create_dir_all(machine.path("/sys/class/net/wlan0/wireless")).expect("laid out");
        let record = run(&machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert!(
            record.evidence[0].starts_with("the system bus was not reached: "),
            "{:?}",
            record.evidence
        );
    }

    #[test]
    fn every_key_management_of_sae_s_holds() {
        for mode in super::SAE {
            assert_eq!(judged("wlan0", mode).0, Verdict::Held);
        }
        assert_eq!(judged("wlan0", "").0, Verdict::Unmet);
        assert_eq!(judged("wlan0", "OWE").0, Verdict::Failed);
    }
}
