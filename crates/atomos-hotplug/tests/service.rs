// SPDX-License-Identifier: Apache-2.0

//! The service's rounds against a machine's sysfs laid in a test's
//! directory (decision 0310): what each state admits, holds and refuses,
//! what the lock remembers, what came while locked, and the mark that
//! refuses a device whose driver ended the service.

mod common;

use std::cell::Cell;

use atomos_hotplug::service::{Service, USB_NAME, USB_STATE};
use atomos_journal::message::hotplug::{
    USB_ADMITTED, USB_CONTROLLER_NOT_HELD, USB_DEVICE_ENDED_THE_SERVICE, USB_DEVICE_NOT_CONFIGURED,
    USB_GATES_KEPT, USB_GATES_OPENED, USB_HELD, USB_INTERFACE_NOT_ADMITTED, USB_MARK_NOT_REMOVED,
    USB_MARK_NOT_WRITTEN, USB_MEMORY_NOT_KEPT, USB_REFUSED, USB_STATE_SEEN,
};
use atomos_journal::{Priority, Recording};
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_usb_admission::State;
use atomos_usb_admission::bus::Bus;
use atomos_usb_admission::drivers::Families;

use common::{COMPOSITE, HUB, KEYBOARD, LYING, LYING_HUB, Machine, STICK, said};

/// The service for `machine`, and what it said starting.
fn started(machine: &Machine) -> (Service, Recording) {
    let mut journal = Recording::default();
    let service = Service::start(
        Bus::under(&machine.sys()),
        Families::read(&machine.modules()).expect("the tables"),
        &machine.runtime(),
        &mut journal,
    )
    .expect("started");
    (service, journal)
}

/// Two rounds in `state`: one that configures what was plugged in, one
/// that decides its interfaces. What they said.
fn rounds(service: &mut Service, state: State) -> Recording {
    let mut journal = Recording::default();
    for _ in 0..2 {
        service.reconcile(&mut || state, &mut journal);
    }
    journal
}

/// Whether `journal` says the verdict `message` -- admitted, held or
/// refused, each at its priority -- of the USB device or interface `name`
/// while the machine is `state`.
fn told(journal: &Recording, message: &atomos_catalogue::Entry, name: &str, state: &str) -> bool {
    let priority = if message.id == USB_ADMITTED.id {
        Priority::Info
    } else if message.id == USB_HELD.id {
        Priority::Notice
    } else {
        Priority::Warning
    };
    said(
        &journal.entries,
        message,
        priority,
        &[(USB_NAME, name), (USB_STATE, state)],
    )
}

/// Whether `journal` says `message` at `priority`.
fn says(journal: &Recording, message: &atomos_catalogue::Entry, priority: Priority) -> bool {
    said(&journal.entries, message, priority, &[])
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
    let journal = rounds(&mut service, State::Absent);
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
    assert!(
        said(
            &journal.entries,
            &USB_STATE_SEEN,
            Priority::Info,
            &[(USB_STATE, "locked")]
        ),
        "{journal:?}"
    );
    for (message, name) in [
        (&USB_ADMITTED, "1-1:1.0"),
        (&USB_HELD, "1-2:1.0"),
        (&USB_REFUSED, "1-3:1.0"),
        (&USB_ADMITTED, "1-4:1.0"),
        (&USB_ADMITTED, "1-5:1.0"),
        (&USB_REFUSED, "1-6:1.0"),
        (&USB_HELD, "1-7:1.0"),
        (&USB_REFUSED, "1-7:1.1"),
    ] {
        assert!(
            told(&journal, message, name, "locked"),
            "{} {name} in {journal:?}",
            message.id
        );
    }
    // One verdict each, and the state: nothing else.
    assert_eq!(journal.entries.len(), 9, "{journal:?}");
    // Said once: a third round says nothing.
    assert_eq!(rounds(&mut service, State::Absent), Recording::default());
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
    let journal = rounds(&mut service, State::Present);
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "0");
    assert_eq!(machine.switch("1-1", "1-1:1.0"), "1");
    // Held while unlocked: it came while the machine was locked.
    assert!(
        told(&journal, &USB_HELD, "1-2:1.0", "unlocked"),
        "{journal:?}"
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
    let journal = rounds(&mut service, State::Absent);
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "1");
    // A stick admitted while locked: it was there when the machine was.
    assert!(
        told(&journal, &USB_ADMITTED, "1-2:1.0", "locked"),
        "{journal:?}"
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
    service.reconcile(&mut || State::Present, &mut Recording::default());
    let asked = Cell::new(0);
    let mut now = || {
        asked.set(asked.get() + 1);
        if asked.get() == 1 {
            State::Present
        } else {
            State::Absent
        }
    };
    service.reconcile(&mut now, &mut Recording::default());
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "0");
    assert!(asked.get() >= 2);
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
    service.reconcile(&mut || State::Present, &mut Recording::default());
    // The mark the service writes before it admits, left as a crash leaves it.
    let marks = machine.runtime().join("refused");
    let mut left = None;
    let mut journal = Recording::default();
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
    let (mut service, journal) = started(&machine);
    assert_eq!(
        journal.said(),
        [USB_DEVICE_ENDED_THE_SERVICE.id],
        "{journal:?}"
    );
    assert_eq!(journal.entries[0].priority, Priority::Critical);
    let journal = rounds(&mut service, State::Present);
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "0");
    assert!(
        told(&journal, &USB_REFUSED, "1-2", "unlocked"),
        "{journal:?}"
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
    let journal = rounds(&mut service, State::Present);
    assert_eq!(machine.switch("1-2", "1-2"), "0");
    assert!(
        says(&journal, &USB_CONTROLLER_NOT_HELD, Priority::Error),
        "{journal:?}"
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
        &mut Recording::default(),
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
    let mut journal = Recording::default();
    assert!(atomos_hotplug::opening::open(
        &Bus::under(&machine.sys()),
        &machine.runtime(),
        &mut journal
    ));
    assert_eq!(machine.switch("1-2", "1-2"), "1");
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "1");
    assert_eq!(journal.said(), [USB_GATES_OPENED.id], "{journal:?}");
    assert_eq!(journal.entries[0].priority, Priority::Critical);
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
    let mut journal = Recording::default();
    assert!(!atomos_hotplug::opening::open(
        &Bus::under(&machine.sys()),
        &machine.runtime(),
        &mut journal
    ));
    // Said all the same, and the switch refused made it false.
    assert!(
        says(&journal, &USB_GATES_OPENED, Priority::Critical),
        "{journal:?}"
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
    let mut journal = Recording::default();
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
    assert_eq!(journal.said(), [USB_GATES_KEPT.id], "{journal:?}");
    assert_eq!(journal.entries[0].priority, Priority::Critical);
    // Marks that cannot be read may hold one: nothing is opened either.
    std::fs::remove_dir_all(machine.runtime().join("refused")).expect("removed");
    std::fs::write(machine.runtime().join("refused"), "").expect("a file in its place");
    let mut journal = Recording::default();
    assert!(atomos_hotplug::opening::open(
        &Bus::under(&machine.sys()),
        &machine.runtime(),
        &mut journal
    ));
    assert_eq!(machine.switch("1-2", "1-2"), "0");
    assert_eq!(journal.said(), [USB_GATES_KEPT.id], "{journal:?}");
    assert_eq!(journal.entries[0].priority, Priority::Critical);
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
    let journal = rounds(&mut service, State::Present);
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "0", "{journal:?}");
    assert_eq!(machine.switch("1-3", "1-3:1.1"), "0", "{journal:?}");
    // Held while unlocked: it came while the machine was locked.
    assert!(
        told(&journal, &USB_HELD, "1-3:1.1", "unlocked"),
        "{journal:?}"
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
    let journal = rounds(&mut service, State::Absent);
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "1", "{journal:?}");
    // A stick admitted while locked: it was there when the machine was.
    assert!(
        told(&journal, &USB_ADMITTED, "1-2:1.0", "locked"),
        "{journal:?}"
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
    let journal = rounds(&mut service, State::Absent);
    assert!(
        says(&journal, &USB_MEMORY_NOT_KEPT, Priority::Error),
        "{journal:?}"
    );
    machine.unplug("1-2");
    machine.plug("1-2", STICK, false);
    rounds(&mut service, State::Absent);
    assert_eq!(
        machine.switch("1-2", "1-2:1.0"),
        "1",
        "remembered by the run"
    );
    let journal = rounds(&mut service, State::Present);
    assert!(
        says(&journal, &USB_MEMORY_NOT_KEPT, Priority::Error),
        "{journal:?}"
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
        let (mut service, journal) = started(&machine);
        assert_eq!(
            journal.said(),
            [USB_MEMORY_NOT_KEPT.id],
            "{unreadable}: {journal:?}"
        );
        assert_eq!(journal.entries[0].priority, Priority::Error);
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
    service.reconcile(&mut || State::Present, &mut Recording::default());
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
    let journal = rounds(&mut service, State::Absent);
    for name in ["1-3:1.0", "1-4:1.0"] {
        assert!(
            told(&journal, &USB_REFUSED, name, "locked"),
            "{name}: {journal:?}"
        );
    }
    let journal = rounds(&mut service, State::Present);
    assert_eq!(machine.switch("1-3", "1-3:1.0"), "0");
    assert_eq!(
        machine.switch("1-4", "1-4:1.0"),
        "0",
        "a lying hub asks too"
    );
    assert!(
        told(&journal, &USB_HELD, "1-3:1.0", "unlocked"),
        "{journal:?}"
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
    let journal = rounds(&mut service, State::Present);
    assert_eq!(machine.switch("1-1", "1-1"), "0");
    assert!(
        said(
            &journal.entries,
            &USB_MARK_NOT_WRITTEN,
            Priority::Error,
            &[(USB_NAME, "1-1")]
        ),
        "{journal:?}"
    );
    std::fs::remove_dir_all(machine.runtime().join("while-locked")).expect("removed");
    std::fs::write(machine.runtime().join("while-locked"), "").expect("a file in its place");
    machine.plug("1-2", STICK, false);
    let journal = rounds(&mut service, State::Absent);
    // That it came while the machine was locked, of this device: the
    // memory of the lock, not its mark, which the same fault fails too.
    assert!(
        said(
            &journal.entries,
            &USB_MEMORY_NOT_KEPT,
            Priority::Error,
            &[(USB_NAME, "1-2")]
        ),
        "{journal:?}"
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
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the device file this test's machine made, closed to provoke"
    )]
    std::fs::set_permissions(
        device(&machine, "1-2").join("authorized"),
        std::fs::Permissions::from_mode(0o400),
    )
    .expect("read-only");
    std::fs::remove_file(device(&machine, "1-3").join("1-3:1.0/modalias")).expect("removed");
    let (mut service, _) = started(&machine);
    let journal = rounds(&mut service, State::Present);
    assert_eq!(
        machine.switch("1-1", "1-1"),
        "0",
        "a device that says nothing"
    );
    assert_eq!(machine.switch("1-2", "1-2"), "0");
    assert!(
        said(
            &journal.entries,
            &USB_DEVICE_NOT_CONFIGURED,
            Priority::Warning,
            &[(USB_NAME, "1-2")]
        ),
        "{journal:?}"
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
    let journal = rounds(&mut service, State::Present);
    assert!(
        said(
            &journal.entries,
            &USB_INTERFACE_NOT_ADMITTED,
            Priority::Warning,
            &[(USB_NAME, "1-5:1.0")]
        ),
        "{journal:?}"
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
    service.reconcile(&mut || State::Present, &mut Recording::default());
    let marks = machine.runtime().join("refused");
    let mut journal = Recording::default();
    let asked = Cell::new(0);
    service.reconcile(
        &mut || {
            asked.set(asked.get() + 1);
            // Asked again before the admission, with the mark written: the
            // marks' directory can no longer be written, so it stays.
            if asked.get() == 2 {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "made here: the marks' directory this test made, closed to provoke"
                )]
                std::fs::set_permissions(&marks, std::fs::Permissions::from_mode(0o500))
                    .expect("read-only");
            }
            State::Present
        },
        &mut journal,
    );
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the marks' directory this test made, opened again"
    )]
    std::fs::set_permissions(&marks, std::fs::Permissions::from_mode(0o700)).expect("writable");
    assert!(
        said(
            &journal.entries,
            &USB_MARK_NOT_REMOVED,
            Priority::Error,
            &[(USB_NAME, "1-1")]
        ),
        "{journal:?}"
    );
    let (_, journal) = started(&machine);
    assert!(
        says(&journal, &USB_DEVICE_ENDED_THE_SERVICE, Priority::Critical),
        "{journal:?}"
    );
    let (mut service, journal) = started(&machine);
    assert_eq!(
        journal,
        Recording::default(),
        "said once, at the start that found it"
    );
    let journal = rounds(&mut service, State::Present);
    assert!(
        told(&journal, &USB_REFUSED, "1-1", "unlocked"),
        "{journal:?}"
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
    let (opened, journal) = std::thread::spawn(move || {
        let mut journal = atomos_journal::Recording::default();
        let opened = atomos_hotplug::opening::opened(&sys, &runtime, &mut journal);
        (opened, journal)
    })
    .join()
    .expect("the thread ended");
    assert!(opened);
    assert_eq!(
        journal.said(),
        [atomos_journal::message::hotplug::USB_GATES_OPENED.id],
        "{journal:?}"
    );
    assert_eq!(
        journal.entries[0].priority,
        atomos_journal::Priority::Critical
    );
    assert_eq!(machine.switch("1-2", "1-2:1.0"), "1");
    machine.unconfinable();
    let (sys, runtime) = (machine.sys(), machine.runtime());
    let journal = std::thread::spawn(move || {
        let mut journal = atomos_journal::Recording::default();
        atomos_hotplug::opening::opened(&sys, &runtime, &mut journal);
        journal
    })
    .join()
    .expect("the thread ended");
    assert_eq!(
        journal.said().first(),
        Some(&atomos_journal::message::hotplug::USB_SERVICE_UNCONFINED.id),
        "{journal:?}"
    );
    assert_eq!(journal.entries[0].priority, atomos_journal::Priority::Error);
    assert!(
        journal.entries[0]
            .text
            .starts_with("it runs unconfined, its writes bounded by its unit alone: "),
        "{journal:?}"
    );
    assert!(
        journal
            .of(&atomos_journal::message::hotplug::USB_GATES_OPENED)
            .len()
            == 1,
        "{journal:?}"
    );
}
