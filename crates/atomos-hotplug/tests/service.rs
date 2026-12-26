// SPDX-License-Identifier: Apache-2.0

//! The service's rounds against a machine's sysfs laid in a test's
//! directory (decision 0310): what each state admits, holds and refuses,
//! what the lock remembers, what came while locked, and the mark that
//! refuses a device whose driver ended the service.

mod common;

use std::cell::Cell;

use atomos_hotplug::service::Service;
use atomos_init::peripherals::State;
use atomos_init::peripherals::bus::Bus;
use atomos_init::peripherals::drivers::Families;
use atomos_syscall_process::replacement::{Existing, Name, moved};

use common::{COMPOSITE, HUB, KEYBOARD, LYING, LYING_HUB, Machine, STICK};

/// The service for `machine`, and what it said starting.
fn started(machine: &Machine) -> (Service, String) {
    let mut journal = Vec::new();
    let service = Service::start(
        Bus::under(&machine.sys()),
        Families::read(&machine.modules()).expect("the tables"),
        &machine.runtime(),
        &mut journal,
    )
    .expect("started");
    (service, String::from_utf8(journal).expect("text"))
}

/// Two rounds in `state`: one that configures what was plugged in, one
/// that decides its interfaces. What they said.
fn rounds(service: &mut Service, state: State) -> String {
    let mut journal = Vec::new();
    for _ in 0..2 {
        service.reconcile(&mut || state, &mut journal);
    }
    String::from_utf8(journal).expect("text")
}

/// Verifies: REQ-PERIPHERAL-1, REQ-PERIPHERAL-3, REQ-PERIPHERAL-19. Technique: partition. Oracle: specification.
/// What a locked machine is plugged with -- a keyboard, a stick, a lying
/// "keyboard", a built-in stick, a hub, a lying hub, a keyboard with a
/// lying second interface; the owner's rule of 2026-12-23 06:24, item 2;
/// each verdict said once.
#[test]
fn a_locked_machine_admits_input_and_what_is_built_in_and_holds_a_stick() {
    let machine = Machine::new();
    machine.plug("1-1", KEYBOARD, false);
    machine.plug("1-2", STICK, false);
    machine.plug("1-3", LYING, false);
    machine.plug("1-4", STICK, true);
    machine.plug("1-5", HUB, false);
    machine.plug("1-6", LYING_HUB, false);
    machine.plug_interfaces("1-7", &COMPOSITE, false);
    let (mut service, _) = started(&machine);
    let said = rounds(&mut service, State::Absent);
    let ports = ["1-1", "1-2", "1-3", "1-4", "1-5", "1-6", "1-7"];
    assert_eq!(
        ports.map(|port| machine.switch(port, port)),
        ["1"; 7],
        "every device configured"
    );
    assert_eq!(
        ports.map(|port| machine.switch(port, &format!("{port}:1.0"))),
        ["1", "0", "0", "1", "1", "0", "0"]
    );
    assert_eq!(machine.switch("1-7", "1-7:1.1"), "0");
    assert_eq!(
        std::fs::read_to_string(
            machine
                .sys()
                .join("devices/pci0000:00/0000:00:14.0/usb1/interface_authorized_default")
        )
        .expect("the controller's switch")
        .trim_ascii_end(),
        "0"
    );
    for line in [
        "<6>atomos-hotplug: the machine is locked\n",
        "<6>atomos-hotplug: the USB 1-1:1.0 is admitted while the machine is locked: nothing holds it\n",
        "<5>atomos-hotplug: the USB 1-2:1.0 is held while the machine is locked: a new device gets no driver while the machine is locked\n",
        "<4>atomos-hotplug: the USB 1-3:1.0 is refused while the machine is locked: it says it is an input device, and a driver of another kind would take it\n",
        "<6>atomos-hotplug: the USB 1-4:1.0 is admitted while the machine is locked: it is fixed in the machine\n",
        "<6>atomos-hotplug: the USB 1-5:1.0 is admitted while the machine is locked: it is a hub\n",
        "<4>atomos-hotplug: the USB 1-6:1.0 is refused while the machine is locked: it says it is a hub, and a driver of another kind would take it\n",
        "<5>atomos-hotplug: the USB 1-7:1.0 is held while the machine is locked: another interface of its device is refused\n",
        "<4>atomos-hotplug: the USB 1-7:1.1 is refused while the machine is locked: it says it is an input device, and a driver of another kind would take it\n",
    ] {
        assert!(said.contains(line), "{line:?} in {said}");
    }
    // Said once: a third round says nothing.
    assert_eq!(rounds(&mut service, State::Absent), "");
}

/// Verifies: REQ-PERIPHERAL-2. Technique: partition. Oracle: specification.
/// Equivalence partitioning of an unlocked machine's devices; the owner's rule, item 1.
#[test]
fn an_unlocked_machine_admits_a_new_device_at_once() {
    let machine = Machine::new();
    let (mut service, _) = started(&machine);
    rounds(&mut service, State::Present);
    machine.plug("1-2", STICK, false);
    machine.plug("1-3", LYING, false);
    rounds(&mut service, State::Present);
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "1");
    assert_eq!(machine.switch("1-3", "1-3:1.0"), "1");
    assert_eq!(
        std::fs::read_to_string(machine.sys().join("bus/usb/drivers_probe")).expect("the probe"),
        "1-3:1.0"
    );
}

/// Verifies: REQ-PERIPHERAL-1, REQ-PERIPHERAL-2. Technique: state-transition. Oracle: specification.
/// State transition -- locked, a stick plugged, unlocked; then gone and plugged again while
/// unlocked; the owner's rule, item 3: what came while locked asks first; plugged while unlocked it
/// works at once.
#[test]
fn what_came_while_locked_waits_after_unlocking_until_it_is_plugged_again() {
    let machine = Machine::new();
    let (mut service, _) = started(&machine);
    rounds(&mut service, State::Present);
    rounds(&mut service, State::Absent);
    machine.plug("1-2", STICK, false);
    machine.plug("1-1", KEYBOARD, false);
    rounds(&mut service, State::Absent);
    let said = rounds(&mut service, State::Present);
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "0");
    assert_eq!(machine.switch("1-1", "1-1:1.0"), "1");
    assert!(
        said.contains("the USB 1-2:1.0 is held while the machine is unlocked: it came while the machine was locked, and waits for the person's answer"),
        "{said}"
    );
    machine.unplug("1-2");
    rounds(&mut service, State::Present);
    machine.plug("1-2", STICK, false);
    rounds(&mut service, State::Present);
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "1");
}

/// Verifies: REQ-PERIPHERAL-18. Technique: state-transition. Oracle: specification.
/// State transition -- admitted while unlocked, locked, re-enumerated the same and as another
/// device; the owner's rule, item 2: what was plugged in at the lock keeps working when it comes
/// back on the same port with the same descriptors.
#[test]
fn what_was_there_at_the_lock_comes_back_and_a_stranger_on_its_port_does_not() {
    let machine = Machine::new();
    machine.plug("1-2", STICK, false);
    let (mut service, _) = started(&machine);
    rounds(&mut service, State::Present);
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "1");
    rounds(&mut service, State::Absent);
    // Re-enumerated after sleep: the same device, held again by the kernel.
    machine.unplug("1-2");
    machine.plug("1-2", STICK, false);
    let said = rounds(&mut service, State::Absent);
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "1");
    assert!(
        said.contains("it was there when the machine was locked"),
        "{said}"
    );
    // Another device on the same port is new.
    machine.unplug("1-2");
    machine.plug(
        "1-2",
        common::Kind {
            descriptors: "another stick",
            ..STICK
        },
        false,
    );
    rounds(&mut service, State::Absent);
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "0");
}

/// Verifies: REQ-PERIPHERAL-1, REQ-PERIPHERAL-5. Technique: state-transition. Oracle: specification.
/// State transition inside a round -- the machine locked between the decision and the write; the
/// study's B5.3: the state is read again before every admission.
#[test]
fn a_lock_during_a_round_is_heard_before_the_next_admission() {
    let machine = Machine::new();
    machine.plug("1-2", STICK, false);
    let (mut service, _) = started(&machine);
    service.reconcile(&mut || State::Present, &mut Vec::new());
    let asked = Cell::new(0);
    let mut now = || {
        asked.set(asked.get() + 1);
        if asked.get() == 1 {
            State::Present
        } else {
            State::Absent
        }
    };
    service.reconcile(&mut now, &mut Vec::new());
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "0");
    assert!(asked.get() >= 2);
}

/// Verifies: REQ-PERIPHERAL-2, REQ-PERIPHERAL-132. Technique: state transition inside a round --
/// nobody's word when the round begins, the relay's first call, telling the machine locked, read
/// before the keyboard's admission. Oracle: the coordinator's ruling of 2026-12-26 on the review's
/// finding 2: the round starts again in the same state once told, and what came while nobody told
/// counts as come while locked, so the stick waits for the person's answer once they are back.
#[test]
fn the_relay_s_first_word_in_the_middle_of_a_round_starts_it_again() {
    use atomos_hotplug::service::Told;

    let machine = Machine::new();
    machine.plug("1-1", KEYBOARD, false);
    machine.plug("1-2", STICK, false);
    let (mut service, _) = started(&machine);
    let mut journal = Vec::new();
    service.reconcile_told(&mut || (State::Absent, Told::Untold), &mut journal);
    assert_eq!(
        [machine.switch("1-1", "1-1"), machine.switch("1-2", "1-2")],
        ["1", "1"]
    );
    let asked = Cell::new(0);
    let mut now = || {
        asked.set(asked.get() + 1);
        match asked.get() {
            1 => (State::Absent, Told::Untold),
            2 => (State::Absent, Told::First(State::Absent)),
            _ => (State::Absent, Told::Told),
        }
    };
    service.reconcile_told(&mut now, &mut journal);
    // Asked at the round's start and before the keyboard's admission; the
    // round started again in the state it had, asking nothing more.
    assert_eq!(asked.get(), 2);
    assert_eq!(machine.switch("1-1", "1-1:1.0"), "1", "input, while locked");
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "0");
    for _ in 0..2 {
        service.reconcile_told(&mut || (State::Present, Told::Told), &mut journal);
    }
    let said = String::from_utf8(journal).expect("text");
    assert!(
        said.contains(
            "the USB 1-2:1.0 is held while the machine is unlocked: it came while the machine \
             was locked"
        ),
        "{said}"
    );
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "0");
}

/// Verifies: REQ-PERIPHERAL-11. Technique: fault-injection. Oracle: specification.
/// Fault injection -- the service ended while it admitted a device, its mark left; decision 0310,
/// "the service dies": a device that crashed the service is refused and never decided again on this
/// boot.
#[test]
fn a_device_being_admitted_when_the_service_ended_is_refused_from_its_next_start() {
    let machine = Machine::new();
    machine.plug("1-2", STICK, false);
    let (mut service, _) = started(&machine);
    service.reconcile(&mut || State::Present, &mut Vec::new());
    // The mark the service writes before it admits, left as a crash leaves it.
    let marks = machine.runtime().join("refused");
    let mut left = None;
    let mut journal = Vec::new();
    service.reconcile(
        &mut || {
            left = std::fs::read_dir(&marks)
                .expect("the marks")
                .flatten()
                .map(|entry| entry.path())
                .next();
            State::Present
        },
        &mut journal,
    );
    let left = left.expect("a mark while the device was decided");
    assert!(left.to_string_lossy().ends_with(".deciding"), "{left:?}");
    std::fs::write(&left, "1-2").expect("the mark left");
    std::fs::write(
        machine
            .sys()
            .join("devices/pci0000:00/0000:00:14.0/usb1/1-2/1-2:1.0/authorized"),
        "0\n",
    )
    .expect("held again");
    let (mut service, said) = started(&machine);
    assert!(
        said.starts_with("<2>atomos-hotplug: the service ended while it admitted the USB device"),
        "{said}"
    );
    let said = rounds(&mut service, State::Present);
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "0");
    assert!(
        said.contains(
            "the USB 1-2 is refused while the machine is unlocked: it ended the service before"
        ),
        "{said}"
    );
}

/// Verifies: REQ-PERIPHERAL-4. Technique: fault-injection. Oracle: specification.
/// Fault injection -- a controller whose interfaces cannot be held; no device is configured below a
/// controller that lets interfaces bind by default.
#[test]
fn a_controller_that_cannot_be_held_configures_nothing() {
    let machine = Machine::new();
    machine.plug("1-2", STICK, false);
    std::fs::remove_file(
        machine
            .sys()
            .join("devices/pci0000:00/0000:00:14.0/usb1/interface_authorized_default"),
    )
    .expect("removed");
    let (mut service, _) = started(&machine);
    let said = rounds(&mut service, State::Present);
    assert_eq!(machine.switch("1-2", "1-2"), "0");
    assert!(
        said.contains("<3>atomos-hotplug: a USB controller's interfaces could not be held"),
        "{said}"
    );
}

/// Verifies: REQ-PERIPHERAL-11. Technique: fault-injection. Oracle: specification.
/// Fault injection -- a runtime directory that cannot be used; no service starts without the place
/// its marks are kept.
#[test]
fn a_service_without_its_runtime_directory_does_not_start() {
    let machine = Machine::new();
    std::fs::write(machine.runtime(), "").expect("a file in its place");
    let started = Service::start(
        Bus::under(&machine.sys()),
        Families::read(&machine.modules()).expect("the tables"),
        &machine.runtime(),
        &mut Vec::new(),
    );
    assert!(started.is_err());
}

/// Verifies: REQ-PERIPHERAL-14. Technique: state-transition. Oracle: specification.
/// State transition of every gate from held to open; decision 0310, "the service dies": every
/// device allowed, said as critical.
#[test]
fn opening_admits_every_device_and_says_so_as_critical() {
    let machine = Machine::new();
    machine.plug("1-2", STICK, false);
    let mut journal = Vec::new();
    assert!(atomos_hotplug::opening::open(
        &Bus::under(&machine.sys()),
        &machine.runtime(),
        &mut journal
    ));
    assert_eq!(machine.switch("1-2", "1-2"), "1");
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "1");
    let said = String::from_utf8(journal).expect("text");
    assert_eq!(
        said,
        "<2>atomos-hotplug: the service that decides which USB device gets a driver could not run, so every USB device is admitted, also while the machine is locked, until it starts again\n"
    );
    std::fs::remove_file(
        machine
            .sys()
            .join("module/usbcore/parameters/authorized_default"),
    )
    .expect("removed");
    std::fs::create_dir(
        machine
            .sys()
            .join("module/usbcore/parameters/authorized_default"),
    )
    .expect("a directory");
    let mut journal = Vec::new();
    assert!(!atomos_hotplug::opening::open(
        &Bus::under(&machine.sys()),
        &machine.runtime(),
        &mut journal
    ));
    assert!(
        String::from_utf8(journal)
            .expect("text")
            .contains("; one switch was refused: ")
    );
}

/// Verifies: REQ-PERIPHERAL-14, REQ-PERIPHERAL-11. Technique: state-transition. Oracle: specification.
/// The gates after a device ended the service, its mark left: decision
/// 0310, "the service dies" -- a device that ends the service never opens
/// the gates, whatever it calls itself.
#[test]
fn opening_after_a_device_ended_the_service_opens_nothing() {
    let machine = Machine::new();
    machine.plug("1-2", STICK, false);
    std::fs::create_dir_all(machine.runtime().join("refused")).expect("the marks");
    std::fs::write(
        machine.runtime().join("refused/0123456789abcdef.deciding"),
        "1-2",
    )
    .expect("a mark");
    let mut journal = Vec::new();
    assert!(atomos_hotplug::opening::open(
        &Bus::under(&machine.sys()),
        &machine.runtime(),
        &mut journal
    ));
    assert_eq!(machine.switch("1-2", "1-2"), "0");
    assert_eq!(
        std::fs::read_to_string(
            machine
                .sys()
                .join("module/usbcore/parameters/authorized_default")
        )
        .expect("the parameter")
        .trim_ascii_end(),
        "0"
    );
    assert_eq!(
        String::from_utf8(journal).expect("text"),
        "<2>atomos-hotplug: the service that decides which USB device gets a driver could not run after a USB device may have ended it (0123456789abcdef.deciding), so no gate is opened: no USB device new to the machine gets a driver until it starts again\n"
    );
    // Marks that cannot be read may hold one: nothing is opened either.
    std::fs::remove_dir_all(machine.runtime().join("refused")).expect("removed");
    std::fs::write(machine.runtime().join("refused"), "").expect("a file in its place");
    let mut journal = Vec::new();
    assert!(atomos_hotplug::opening::open(
        &Bus::under(&machine.sys()),
        &machine.runtime(),
        &mut journal
    ));
    assert_eq!(machine.switch("1-2", "1-2"), "0");
    assert!(
        String::from_utf8(journal)
            .expect("text")
            .contains("(whether one did cannot be read: "),
    );
}

/// Verifies: REQ-PERIPHERAL-1, REQ-PERIPHERAL-2, REQ-PERIPHERAL-11. Technique: state-transition. Oracle: specification.
/// Locked, a stick and a keyboard plugged, the service restarted, then
/// unlocked: what came while locked is still known after the restart --
/// the owner's rule, item 3.
#[test]
fn what_came_while_locked_is_known_after_a_restart() {
    let machine = Machine::new();
    let (mut service, _) = started(&machine);
    rounds(&mut service, State::Absent);
    machine.plug("1-2", STICK, false);
    machine.plug_interfaces("1-3", &[KEYBOARD, STICK], false);
    rounds(&mut service, State::Absent);
    assert_eq!(machine.switch("1-3", "1-3:1.0"), "1");
    assert_eq!(machine.switch("1-3", "1-3:1.1"), "0");
    drop(service);
    let (mut service, _) = started(&machine);
    rounds(&mut service, State::Absent);
    let said = rounds(&mut service, State::Present);
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "0", "{said}");
    assert_eq!(machine.switch("1-3", "1-3:1.1"), "0", "{said}");
    assert!(
        said.contains("the USB 1-3:1.1 is held while the machine is unlocked: it came while the machine was locked"),
        "{said}"
    );
}

/// Verifies: REQ-PERIPHERAL-18, REQ-PERIPHERAL-11. Technique: state-transition. Oracle: specification.
/// A stick there at the lock, the service started again while locked, the
/// stick re-enumerated -- the machine woke: it is still what was there; and
/// once unlocked, what the lock remembered is forgotten (the coordinator,
/// 2026-12-23: a restart changes nothing).
#[test]
fn what_was_there_at_the_lock_is_known_after_a_restart() {
    let machine = Machine::new();
    machine.plug("1-2", STICK, false);
    let (mut service, _) = started(&machine);
    rounds(&mut service, State::Present);
    rounds(&mut service, State::Absent);
    drop(service);
    let (mut service, _) = started(&machine);
    machine.unplug("1-2");
    machine.plug("1-2", STICK, false);
    let said = rounds(&mut service, State::Absent);
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "1", "{said}");
    assert!(
        said.contains("it was there when the machine was locked"),
        "{said}"
    );
    rounds(&mut service, State::Present);
    assert!(!machine.runtime().join("at-the-lock").exists(), "forgotten");
    // Locked again after a restart: what is there now, not before.
    drop(service);
    machine.unplug("1-2");
    let (mut service, _) = started(&machine);
    rounds(&mut service, State::Absent);
    machine.plug("1-2", STICK, false);
    rounds(&mut service, State::Absent);
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "0");
}

/// Verifies: REQ-PERIPHERAL-18, REQ-PERIPHERAL-11. Technique: fault-injection. Oracle: specification.
/// What was there at the lock cannot be kept, nor forgotten, nor read
/// again: each said; the run remembers it all the same, and a start that
/// cannot read it holds what it held -- the service starts, as a start that
/// failed would in the end open every gate (the owner's rule, item 6).
#[test]
fn a_lock_that_cannot_be_kept_is_said_and_remembered_by_the_run() {
    let machine = Machine::new();
    machine.plug("1-2", STICK, false);
    let (mut service, _) = started(&machine);
    rounds(&mut service, State::Present);
    let kept = machine.runtime().join("at-the-lock");
    std::fs::write(&kept, "").expect("a file in its place");
    let said = rounds(&mut service, State::Absent);
    assert!(
        said.contains(
            "<3>atomos-hotplug: what was there when the machine was locked cannot be kept"
        ),
        "{said}"
    );
    machine.unplug("1-2");
    machine.plug("1-2", STICK, false);
    rounds(&mut service, State::Absent);
    assert_eq!(
        machine.switch("1-2", "1-2:1.0"),
        "1",
        "remembered by the run"
    );
    let said = rounds(&mut service, State::Present);
    assert!(
        said.contains(
            "<3>atomos-hotplug: what was there when the machine was last locked cannot be forgotten"
        ),
        "{said}"
    );
    rounds(&mut service, State::Absent);
    drop(service);
    for unreadable in [
        "a file",
        "a device without its facts",
        "a port that is no text",
    ] {
        let device = kept.join("a-device");
        if unreadable == "a device without its facts" {
            std::fs::remove_file(&kept).expect("removed");
            std::fs::create_dir_all(&device).expect("a device's place");
        }
        if unreadable == "a port that is no text" {
            std::fs::write(device.join("port"), [0xFF, 0xFE]).expect("its port");
            std::fs::write(device.join("identity"), "stick").expect("its identity");
            std::fs::write(device.join("interfaces"), [0]).expect("its interfaces");
        }
        let (mut service, said) = started(&machine);
        assert!(
            said.contains(
                "<3>atomos-hotplug: what was there when the machine was locked cannot be read, so it is held while the lock lasts: "
            ),
            "{unreadable}: {said}"
        );
        machine.unplug("1-2");
        machine.plug("1-2", STICK, false);
        rounds(&mut service, State::Absent);
        assert_eq!(machine.switch("1-2", "1-2:1.0"), "0", "{unreadable}");
    }
}

/// Verifies: REQ-PERIPHERAL-18. Technique: partition. Oracle: specification.
/// What was there at the lock is matched by all it is -- port, descriptors
/// and serial -- never by the name of the place it is kept under: kept
/// under another name it is still known; its name kept but what it says
/// changed, it is not (decision 0310: a perfect clone on the same port
/// passes, nothing less).
#[test]
fn what_was_there_at_the_lock_is_known_by_all_it_is_not_by_its_mark() {
    for (renamed, identity) in [(true, None), (false, Some("another stick"))] {
        let machine = Machine::new();
        machine.plug("1-2", STICK, false);
        let (mut service, _) = started(&machine);
        rounds(&mut service, State::Present);
        rounds(&mut service, State::Absent);
        drop(service);
        let kept = machine.runtime().join("at-the-lock");
        let device = std::fs::read_dir(&kept)
            .expect("the lock kept")
            .next()
            .expect("the stick kept")
            .expect("its place")
            .path();
        if renamed {
            moved(
                Name::path(&device),
                Name::path(&kept.join("anything")),
                Existing::Replaced,
            )
            .expect("renamed");
        }
        if let Some(identity) = identity {
            std::fs::write(device.join("identity"), identity).expect("another identity");
        }
        let (mut service, _) = started(&machine);
        machine.unplug("1-2");
        machine.plug("1-2", STICK, false);
        rounds(&mut service, State::Absent);
        assert_eq!(
            machine.switch("1-2", "1-2:1.0"),
            if renamed { "1" } else { "0" },
            "renamed {renamed}, identity {identity:?}"
        );
    }
}

/// Verifies: REQ-PERIPHERAL-1, REQ-PERIPHERAL-18. Technique: state-transition. Oracle: specification.
/// A stick plugged after the lock but before the service's next round: it
/// had no interface admitted, so it was not there for the person, and it
/// counts as come while locked -- the owner's rule, items 2 and 3.
#[test]
fn a_device_plugged_before_the_round_of_the_lock_came_while_locked() {
    let machine = Machine::new();
    let (mut service, _) = started(&machine);
    rounds(&mut service, State::Present);
    machine.plug("1-2", STICK, false);
    // Configured while unlocked; its interface not yet decided.
    service.reconcile(&mut || State::Present, &mut Vec::new());
    assert_eq!(machine.switch("1-2", "1-2"), "1");
    rounds(&mut service, State::Absent);
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "0");
    rounds(&mut service, State::Present);
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "0");
}

/// Verifies: REQ-PERIPHERAL-3, REQ-PERIPHERAL-2. Technique: state-transition. Oracle: specification.
/// A lying "keyboard" refused while locked, then unlocked, then plugged
/// again: the refusal stands for the lock, not the boot -- unlocked it waits
/// as anything that came while locked does, and plugged while unlocked it
/// works (the owner's rule, items 1 and 3).
#[test]
fn a_refusal_while_locked_lasts_for_the_lock_alone() {
    let machine = Machine::new();
    let (mut service, _) = started(&machine);
    rounds(&mut service, State::Absent);
    machine.plug("1-3", LYING, false);
    machine.plug("1-4", LYING_HUB, false);
    let said = rounds(&mut service, State::Absent);
    assert!(said.contains("the USB 1-3:1.0 is refused"), "{said}");
    assert!(said.contains("the USB 1-4:1.0 is refused"), "{said}");
    let said = rounds(&mut service, State::Present);
    assert_eq!(machine.switch("1-3", "1-3:1.0"), "0");
    assert_eq!(
        machine.switch("1-4", "1-4:1.0"),
        "0",
        "a lying hub asks too"
    );
    assert!(
        said.contains("the USB 1-3:1.0 is held while the machine is unlocked"),
        "{said}"
    );
    machine.unplug("1-3");
    rounds(&mut service, State::Present);
    machine.plug("1-3", LYING, false);
    rounds(&mut service, State::Present);
    assert_eq!(machine.switch("1-3", "1-3:1.0"), "1");
}

/// Verifies: REQ-PERIPHERAL-11. Technique: fault-injection. Oracle: specification.
/// The marks' directory gone from under a running service: no device is
/// admitted without its mark, each is held and said, and the service goes
/// on.
#[test]
fn a_mark_that_cannot_be_written_holds_its_device() {
    let machine = Machine::new();
    machine.plug("1-1", KEYBOARD, false);
    let (mut service, _) = started(&machine);
    std::fs::remove_dir_all(machine.runtime().join("refused")).expect("removed");
    std::fs::write(machine.runtime().join("refused"), "").expect("a file in its place");
    let said = rounds(&mut service, State::Present);
    assert_eq!(machine.switch("1-1", "1-1"), "0");
    assert!(
        said.contains("<3>atomos-hotplug: the USB device 1-1 is held, as the mark that would refuse it should its driver end the service cannot be written: "),
        "{said}"
    );
    std::fs::remove_dir_all(machine.runtime().join("while-locked")).expect("removed");
    std::fs::write(machine.runtime().join("while-locked"), "").expect("a file in its place");
    machine.plug("1-2", STICK, false);
    let said = rounds(&mut service, State::Absent);
    assert!(
        said.contains("<3>atomos-hotplug: that the USB device 1-2 came while the machine was locked cannot be kept"),
        "{said}"
    );
    // Kept by the run all the same: unlocked, it still waits.
    std::fs::remove_file(machine.runtime().join("refused")).expect("removed");
    std::fs::create_dir(machine.runtime().join("refused")).expect("the marks again");
    rounds(&mut service, State::Present);
    assert_eq!(machine.switch("1-2", "1-2"), "1");
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "0");
}

/// The directory of the device on `port` of `machine`'s controller.
fn device(machine: &Machine, port: &str) -> std::path::PathBuf {
    machine
        .sys()
        .join("devices")
        .join(common::CONTROLLER)
        .join(port)
}

/// Verifies: REQ-PERIPHERAL-1, REQ-PERIPHERAL-19. Technique: fault-injection. Oracle: specification.
/// What the kernel's files refuse -- a device that says nothing of what it
/// is, a configuration refused, an interface that says nothing of itself,
/// a probe refused: each is passed by, the refusals said, and the round
/// goes on to every other device.
#[test]
fn what_the_kernel_refuses_is_passed_by_and_said() {
    use std::os::unix::fs::PermissionsExt as _;
    let machine = Machine::new();
    machine.plug("1-1", KEYBOARD, false);
    machine.plug("1-2", STICK, false);
    machine.plug("1-3", KEYBOARD, false);
    machine.plug("1-4", KEYBOARD, false);
    std::fs::remove_file(device(&machine, "1-1").join("descriptors")).expect("removed");
    std::fs::set_permissions(
        device(&machine, "1-2").join("authorized"),
        std::fs::Permissions::from_mode(0o400),
    )
    .expect("read-only");
    std::fs::remove_file(device(&machine, "1-3").join("1-3:1.0/modalias")).expect("removed");
    let (mut service, _) = started(&machine);
    let said = rounds(&mut service, State::Present);
    assert_eq!(
        machine.switch("1-1", "1-1"),
        "0",
        "a device that says nothing"
    );
    assert_eq!(machine.switch("1-2", "1-2"), "0");
    assert!(
        said.contains("<4>atomos-hotplug: the USB device 1-2 could not be configured: "),
        "{said}"
    );
    assert_eq!(
        machine.switch("1-3", "1-3:1.0"),
        "0",
        "an interface that says nothing"
    );
    assert_eq!(machine.switch("1-4", "1-4:1.0"), "1");
    machine.plug("1-5", KEYBOARD, false);
    let probe = machine.sys().join("bus/usb/drivers_probe");
    std::fs::remove_file(&probe).expect("removed");
    std::fs::create_dir(&probe).expect("a directory");
    let said = rounds(&mut service, State::Present);
    assert!(
        said.contains("<4>atomos-hotplug: the USB interface 1-5:1.0 could not be admitted: "),
        "{said}"
    );
}

/// Verifies: REQ-PERIPHERAL-11. Technique: fault-injection. Oracle: specification.
/// The mark of a device being admitted that cannot be removed: said, and
/// the device refused once the service starts again -- and again at every
/// start after, a refusal being kept for the boot.
#[test]
fn a_mark_that_cannot_be_removed_refuses_its_device_at_the_next_start() {
    use std::os::unix::fs::PermissionsExt as _;
    let machine = Machine::new();
    machine.plug("1-1", KEYBOARD, false);
    let (mut service, _) = started(&machine);
    service.reconcile(&mut || State::Present, &mut Vec::new());
    let marks = machine.runtime().join("refused");
    let mut journal = Vec::new();
    let asked = Cell::new(0);
    service.reconcile(
        &mut || {
            asked.set(asked.get() + 1);
            // Asked again before the admission, with the mark written: the
            // marks' directory can no longer be written, so it stays.
            if asked.get() == 2 {
                std::fs::set_permissions(&marks, std::fs::Permissions::from_mode(0o500))
                    .expect("read-only");
            }
            State::Present
        },
        &mut journal,
    );
    std::fs::set_permissions(&marks, std::fs::Permissions::from_mode(0o700)).expect("writable");
    let said = String::from_utf8(journal).expect("text");
    assert!(
        said.contains("<3>atomos-hotplug: the mark of the USB device 1-1 cannot be removed, so it is refused once the service starts again: "),
        "{said}"
    );
    let (_, said) = started(&machine);
    assert!(said.starts_with("<2>"), "{said}");
    let (mut service, said) = started(&machine);
    assert_eq!(said, "", "said once, at the start that found it");
    let said = rounds(&mut service, State::Present);
    assert!(
        said.contains(
            "the USB 1-1 is refused while the machine is unlocked: it ended the service before"
        ),
        "{said}"
    );
}

/// A step of the machine's life the model and the service both take.
#[derive(Debug, Clone, Copy)]
enum Step {
    /// A device of the kind at this index of [`KINDS`] plugged into the
    /// port at this index of [`PORTS`], where that is free.
    Plug(usize, usize),
    /// The port at this index unplugged, where a device is in it.
    Unplug(usize),
    /// The machine locked -- or gone to sleep.
    Lock,
    /// The machine unlocked.
    Unlock,
    /// The service started again.
    Restart,
}

/// The ports the property plugs into.
const PORTS: [&str; 3] = ["1-1", "1-2", "1-3"];

/// The kinds it plugs: a keyboard, a stick, a "keyboard" usb-storage takes.
const KINDS: [common::Kind; 3] = [KEYBOARD, STICK, LYING];

/// The owner's rule of 2026-12-23 06:24, as a machine of ports: whether
/// each device works, from the rule alone.
#[derive(Debug, Default)]
struct Rule {
    locked: bool,
    /// Each port's device: its kind, and whether it works.
    ports: [Option<(usize, bool)>; 3],
    /// What worked when the lock began, by port and kind (item 2).
    at_the_lock: std::collections::BTreeSet<(usize, usize)>,
    /// What came while locked and has not been gone while unlocked since
    /// (item 3).
    came_while_locked: std::collections::BTreeSet<(usize, usize)>,
}

impl Rule {
    fn take(&mut self, step: Step) {
        match step {
            Step::Plug(port, kind) => {
                if self.ports[port].is_none() {
                    self.ports[port] = Some((kind, false));
                }
            }
            Step::Unplug(port) => self.ports[port] = None,
            Step::Lock if !self.locked => {
                self.locked = true;
                self.at_the_lock = (0..PORTS.len())
                    .filter_map(|port| match self.ports[port] {
                        Some((kind, true)) => Some((port, kind)),
                        _ => None,
                    })
                    .collect();
            }
            Step::Unlock => {
                self.locked = false;
                self.at_the_lock.clear();
            }
            Step::Lock | Step::Restart => {}
        }
        // Every device decided, as every round decides the whole bus.
        let ports = self.ports;
        if !self.locked {
            self.came_while_locked
                .retain(|(port, kind)| ports[*port].is_some_and(|(here, _)| here == *kind));
        }
        for (port, device) in self.ports.iter_mut().enumerate() {
            let Some((kind, works)) = device else {
                continue;
            };
            let at_the_lock = self.at_the_lock.contains(&(port, *kind));
            if self.locked && !at_the_lock {
                self.came_while_locked.insert((port, *kind));
            }
            // Item 1: unlocked, a new device works at once; item 3: what
            // came while locked waits; item 2: locked, the keyboard and
            // what was there at the lock, nothing else.
            *works = *works
                || if self.locked {
                    at_the_lock || KINDS[*kind].descriptors == KEYBOARD.descriptors
                } else {
                    !self.came_while_locked.contains(&(port, *kind))
                };
        }
    }
}

fn step() -> impl proptest::strategy::Strategy<Value = Step> {
    use proptest::prelude::*;
    prop_oneof![
        3 => (0..PORTS.len(), 0..KINDS.len()).prop_map(|(port, kind)| Step::Plug(port, kind)),
        2 => (0..PORTS.len()).prop_map(Step::Unplug),
        1 => Just(Step::Lock),
        1 => Just(Step::Unlock),
        1 => Just(Step::Restart),
    ]
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PERIPHERAL-1, REQ-PERIPHERAL-2, REQ-PERIPHERAL-3, REQ-PERIPHERAL-11, REQ-PERIPHERAL-18. Technique: property, state-transition. Oracle: specification.
    /// Locks, unlocks, restarts, plugs, unplugs and plugs again, in any
    /// order: after the rounds each announcement brings, every device works
    /// exactly where the owner's rule of 2026-12-23 06:24, items 1 to 3,
    /// says it does -- a model of that rule alone, which a restart of the
    /// service does not change.
    #[test]
    fn every_device_works_where_the_owner_s_rule_says(steps in proptest::collection::vec(step(), 1..24)) {
        let machine = Machine::new();
        let (mut service, _) = started(&machine);
        let mut rule = Rule::default();
        for step in steps {
            match step {
                Step::Plug(port, kind) if rule.ports[port].is_none() => {
                    machine.plug(PORTS[port], KINDS[kind], false);
                }
                Step::Unplug(port) if rule.ports[port].is_some() => machine.unplug(PORTS[port]),
                Step::Restart => {
                    drop(service);
                    service = started(&machine).0;
                }
                _ => {}
            }
            rule.take(step);
            let state = if rule.locked { State::Absent } else { State::Present };
            rounds(&mut service, state);
            for (port, device) in rule.ports.iter().enumerate() {
                if let Some((kind, works)) = device {
                    let name = PORTS[port];
                    proptest::prop_assert_eq!(
                        machine.switch(name, &format!("{name}:1.0")),
                        if *works { "1" } else { "0" },
                        "{} of kind {} after {:?}: {:?}",
                        name,
                        KINDS[*kind].descriptors,
                        step,
                        rule
                    );
                }
            }
        }
    }
}

/// Verifies: REQ-PERIPHERAL-14, decision 0310 ("What opens the gates"). Technique:
/// state-transition -- every gate from held to open by a confined process, and by one the kernel
/// would not confine. Oracle: the decision: every device admitted, said as critical; a confinement
/// refused said, the gates opened all the same.
#[test]
fn opening_confined_admits_every_device_and_unconfined_says_so_first() {
    let machine = Machine::new();
    machine.plug("1-2", STICK, false);
    let (sys, runtime) = (machine.sys(), machine.runtime());
    // No runtime directory: `open` only reads it, and confines itself all the same.
    let (opened, said) = std::thread::spawn(move || {
        let mut journal = Vec::new();
        let opened = atomos_hotplug::opening::opened(&sys, &runtime, &mut journal);
        (opened, String::from_utf8(journal).expect("text"))
    })
    .join()
    .expect("the thread ended");
    assert!(opened);
    assert!(said.starts_with("<2>"), "{said}");
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "1");
    std::fs::remove_file(machine.sys().join("bus/usb/drivers_probe")).expect("no probe");
    let (sys, runtime) = (machine.sys(), machine.runtime());
    let said = std::thread::spawn(move || {
        let mut journal = Vec::new();
        atomos_hotplug::opening::opened(&sys, &runtime, &mut journal);
        String::from_utf8(journal).expect("text")
    })
    .join()
    .expect("the thread ended");
    assert!(
        said.starts_with(
            "<3>atomos-hotplug: it runs unconfined, its writes bounded by its unit alone: "
        ),
        "{said}"
    );
    assert!(said.contains("\n<2>atomos-hotplug: "), "{said}");
}
