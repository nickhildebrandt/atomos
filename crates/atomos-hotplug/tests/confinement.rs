// SPDX-License-Identifier: Apache-2.0

//! Where `atomos-hotplug` may write once it confined itself (decision 0310,
//! "The unit"; archreview-r46 R46-6): below the controllers it found, the
//! bus's probe and its runtime directory while it serves, and `usbcore`'s
//! default while it opens the gates -- and not a PCI device's attribute
//! beside a controller, nor any file it would execute. Each test confines a
//! thread of its own: Landlock confines the thread that asks, and the
//! test's others run on.

mod common;

use std::io::ErrorKind;
use std::path::Path;

use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_usb_admission::bus::Bus;
use atomos_usb_admission::confinement::{Confined, Error, Role};

use common::{CONTROLLER, Machine, STICK};

/// The PCI device the tests' controller hangs off.
const PCI_DEVICE: &str = "pci0000:00/0000:00:14.0";

/// What a write of `value` to `path` came to, as an error's kind.
fn written(path: &Path, value: &str) -> Result<(), ErrorKind> {
    std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|mut file| std::io::Write::write_all(&mut file, value.as_bytes()))
        .map_err(|error| error.kind())
}

/// `machine` with its runtime directory made, as systemd makes it, and a
/// stick plugged in.
fn laid() -> Machine {
    let machine = Machine::new();
    std::fs::create_dir(machine.runtime()).expect("the runtime directory");
    machine.plug("1-2", STICK, false);
    machine.controller(&format!("{PCI_DEVICE}/usb2"));
    machine
}

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The unit"), archreview-r46 R46-6. Technique:
/// partition -- each place the service writes, a PCI device's attribute beside its controller,
/// `usbcore`'s default, a file beside its runtime directory, and a program. Oracle: landlock(7),
/// and the decision's list of what the service writes.
#[test]
fn a_serving_process_writes_its_controllers_its_probe_and_its_runtime_and_nothing_else() {
    let machine = laid();
    let sys = machine.sys();
    let runtime = machine.runtime();
    let outcome = std::thread::spawn(move || {
        let bus = Bus::under(&sys);
        let confined = Confined::lay(&sys, &runtime, Role::Serving).expect("confined");
        let controllers: Vec<String> = confined.controllers().map(str::to_owned).collect();
        let device = sys.join("devices").join(CONTROLLER).join("1-2/authorized");
        let pci = sys.join("devices").join(PCI_DEVICE).join("remove");
        (
            controllers,
            written(&device, "1"),
            written(&bus.probe(), "1-2:1.0"),
            std::fs::write(runtime.join("mark"), "1-2").map_err(|error| error.kind()),
            std::fs::create_dir(runtime.join("kept")).map_err(|error| error.kind()),
            written(&pci, "1"),
            written(&bus.parameter(), "1"),
            std::fs::write(sys.join("beside"), "").map_err(|error| error.kind()),
            match atomos_testkit::run::Run::new("/bin/true").output() {
                Err(atomos_testkit::run::Error::NotStarted { source, .. }) => Err(source.kind()),
                ran => Ok(ran.is_ok()),
            },
        )
    })
    .join()
    .expect("the thread ended");
    let (controllers, device, probe, mark, kept, pci, parameter, beside, executed) = outcome;
    assert_eq!(controllers, ["usb1", "usb2"].map(str::to_owned));
    assert_eq!(device, Ok(()));
    assert_eq!(probe, Ok(()));
    assert_eq!(mark, Ok(()));
    assert_eq!(kept, Ok(()));
    assert_eq!(pci, Err(ErrorKind::PermissionDenied));
    assert_eq!(parameter, Err(ErrorKind::PermissionDenied));
    assert_eq!(beside, Err(ErrorKind::PermissionDenied));
    assert_eq!(executed, Err::<bool, _>(ErrorKind::PermissionDenied));
    // The confined thread wrote what it was let; this one is no part of it.
    assert_eq!(machine.switch("1-2", "1-2"), "1");
    std::fs::write(machine.sys().join("beside"), "").expect("written here");
}

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("What opens the gates"). Technique: partition -- the
/// two places `open` writes beside the controllers, and the runtime directory it only reads.
/// Oracle: landlock(7), and the decision's list of what `open` writes.
#[test]
fn an_opening_process_writes_the_default_and_its_controllers_and_not_the_runtime() {
    let machine = laid();
    let sys = machine.sys();
    let runtime = machine.runtime();
    let (parameter, controller, mark) = std::thread::spawn(move || {
        let bus = Bus::under(&sys);
        Confined::lay(&sys, &runtime, Role::Opening).expect("confined");
        let controller = sys
            .join("devices")
            .join(CONTROLLER)
            .join("interface_authorized_default");
        (
            written(&bus.parameter(), "1"),
            written(&controller, "1"),
            std::fs::write(runtime.join("mark"), "").map_err(|error| error.kind()),
        )
    })
    .join()
    .expect("the thread ended");
    assert_eq!(parameter, Ok(()));
    assert_eq!(controller, Ok(()));
    assert_eq!(mark, Err(ErrorKind::PermissionDenied));
}

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The unit": a controller that comes later).
/// Technique: state-transition -- the controllers as laid, one more, one taken away, one whose name
/// another directory took. Oracle: the domain reaches the directories it was laid on, by inode.
#[test]
fn a_controller_beyond_the_domain_is_found_and_one_taken_away_is_not() {
    let machine = laid();
    let sys = machine.sys();
    let runtime = machine.runtime();
    let confined =
        std::thread::spawn(move || Confined::lay(&sys, &runtime, Role::Serving).expect("confined"))
            .join()
            .expect("the thread ended");
    let bus = Bus::under(&machine.sys());
    assert_eq!(confined.outgrown(&bus), None);
    let sibling = format!("{PCI_DEVICE}/usb2");
    machine.remove_controller(&sibling);
    assert_eq!(confined.outgrown(&bus), None);
    machine.controller("pci0000:00/0000:00:15.0/usb3");
    assert_eq!(confined.outgrown(&bus), Some("usb3".to_owned()));
    machine.remove_controller("pci0000:00/0000:00:15.0/usb3");
    // The first's directory kept aside, so that the second's cannot be
    // given its inode.
    let first = machine.sys().join("devices").join(CONTROLLER);
    moved(
        Name::path(&first),
        Name::path(&first.with_file_name("usb1-gone")),
        Existing::Refused,
    )
    .expect("set aside");
    std::fs::remove_file(machine.sys().join("bus/usb/devices/usb1")).expect("its link");
    machine.controller(CONTROLLER);
    assert_eq!(confined.outgrown(&bus), Some("usb1".to_owned()));
}

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("a controller that comes later"), attack-r27's
/// second finding. Technique: boundary -- a bus whose switches `usbcore` has not made, as on a
/// machine without a USB controller, which never loads it. Oracle: specification -- each role is
/// confined all the same, its controllers' switches written, nothing beside them.
#[test]
fn a_bus_without_its_switches_yet_is_confined_all_the_same() {
    let machine = laid();
    std::fs::remove_file(machine.sys().join("bus/usb/drivers_probe")).expect("no probe");
    std::fs::remove_file(
        machine
            .sys()
            .join("module/usbcore/parameters/authorized_default"),
    )
    .expect("no default");
    for role in [Role::Serving, Role::Opening] {
        let (sys, runtime) = (machine.sys(), machine.runtime());
        let (confined, device, beside) = std::thread::spawn(move || {
            let confined = Confined::lay(&sys, &runtime, role).map(|_| ());
            let device = sys.join("devices").join(CONTROLLER).join("1-2/authorized");
            (
                confined,
                written(&device, "1"),
                std::fs::write(sys.join("beside"), "").map_err(|error| error.kind()),
            )
        })
        .join()
        .expect("the thread ended");
        assert!(confined.is_ok(), "{role:?}: {confined:?}");
        assert_eq!(device, Ok(()), "{role:?}");
        assert_eq!(beside, Err(ErrorKind::PermissionDenied), "{role:?}");
    }
}

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The unit"). Technique: fault-injection -- a runtime
/// directory that is not there. Oracle: the error names the place it could not grant.
#[test]
fn a_place_that_is_not_there_is_named_and_nothing_is_confined() {
    let machine = Machine::new();
    let sys = machine.sys();
    let runtime = machine.runtime();
    let (refused, beside) = std::thread::spawn(move || {
        let refused = Confined::lay(&sys, &runtime, Role::Serving);
        (refused, std::fs::write(sys.join("beside"), ""))
    })
    .join()
    .expect("the thread ended");
    let error = refused.expect_err("refused");
    assert!(
        matches!(error, Error::Granted { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        atomos_error::said(&error),
        format!(
            "where it writes, {}, could not be granted: {}",
            machine.runtime().display(),
            atomos_syscall_process::Errno::NOENT
        )
    );
    beside.expect("an unconfined thread writes where it may");
}
