// SPDX-License-Identifier: Apache-2.0

//! USB storage admitted while PID 1 looks for the system (decision 0310):
//! the kernel holds every new USB device and its interfaces, so a disk
//! behind USB -- the system's own, on a machine that starts from one --
//! shows nothing until it is admitted. Hubs, storage and input alone are,
//! by the decision `atomos-hotplug` makes on the running machine, in
//! [`State::FindingTheSystem`]; once the system is found, every disk but
//! its own is withdrawn again and waits, held, for the service, as anything
//! plugged in while the machine is locked does.
//!
//! What a disk present at power-on still meets on the way: the kernel reads
//! its partition table while it is looked through. That is the residual
//! decision 0310 states. Where the system's own disk cannot be told among
//! them, none is withdrawn, and that is said: a machine that started from
//! USB must not lose its system to a link it could not read.

use std::path::Path;

use atomos_error::said;
use atomos_journal::Priority;

use super::bus::{Bus, Interface};
use super::drivers::{Families, Family};
use super::{Facts, HUB, MASS_STORAGE, Origin, State, Verdict, decide};
use crate::Logged;

/// The search for the system, and what it admitted that could carry a
/// disk: storage, and a hub another driver would also take -- the kernel
/// offers an interface to the next matching driver where the hub driver
/// turns it away.
#[derive(Debug)]
pub struct Search {
    bus: Bus,
    families: Families,
    sys: std::path::PathBuf,
    admitted: Vec<Interface>,
}

impl Search {
    /// A search under `sys`, `/sys` on a machine, matching drivers by
    /// `families`.
    #[must_use]
    pub fn under(sys: &Path, families: Families) -> Self {
        Self {
            bus: Bus::under(sys),
            families,
            sys: sys.to_owned(),
            admitted: Vec::new(),
        }
    }

    /// Every device the kernel holds configured and every hub, storage and
    /// input interface of one admitted; nothing where the kernel holds
    /// nothing. What is to be said of it, each line with its priority.
    pub fn admit(&mut self) -> Vec<Logged> {
        if !self.bus.holding() {
            return Vec::new();
        }
        // Listed before the controllers are held: a controller that comes
        // after the listing has none of its devices among them, so none is
        // configured below a controller that still lets interfaces bind.
        let devices = self.bus.devices();
        if let Err(error) = self.bus.hold_controllers() {
            // The decision cannot be made: every gate is opened, loudly,
            // rather than a machine that starts from USB left unable to
            // (decision 0310, "the service dies").
            let opened = match self.bus.open() {
                Ok(()) => "every USB device is admitted".to_owned(),
                Err(error) => format!("opening every gate failed as well: {}", said(&error)),
            };
            return vec![Logged::new(
                Priority::Critical,
                format!(
                    "a USB controller's interfaces could not be held, so no USB device can be \
                     decided: {}; {opened}, and nothing new is held until the machine starts \
                     again",
                    said(&error)
                ),
            )];
        }
        let mut said = Vec::new();
        for device in devices {
            if !device.configured().unwrap_or(true) && device.configure().is_err() {
                continue;
            }
            for interface in device.interfaces() {
                if interface.admitted().unwrap_or(true) {
                    continue;
                }
                let (Ok(class), Ok(modalias)) = (interface.class(), interface.modalias()) else {
                    continue;
                };
                let facts = Facts {
                    class,
                    drivers: self.families.matched(&modalias),
                };
                if decide(State::FindingTheSystem, Origin::New, facts) != Verdict::Admitted {
                    continue;
                }
                let matched = facts.drivers;
                let disk =
                    class == MASS_STORAGE || (class == HUB && matched.beside(Family::Hub) > 0);
                match self.bus.admit(&interface) {
                    Ok(()) if !disk => {}
                    Ok(()) => {
                        said.push(Logged::new(
                            Priority::Info,
                            format!(
                                "the USB interface {} is admitted to look for the system on",
                                interface.name()
                            ),
                        ));
                        self.admitted.push(interface);
                    }
                    Err(error) => said.push(Logged::new(
                        Priority::Warning,
                        format!(
                            "the USB interface {} could not be admitted: {}",
                            interface.name(),
                            atomos_error::said(&error)
                        ),
                    )),
                }
            }
        }
        said
    }

    /// Every storage interface admitted for the search withdrawn but the one
    /// that carries `system`, the device of the partition the system was
    /// found on. What is to be said of it.
    pub fn withdraw_all_but(&mut self, system: &Path) -> Vec<Logged> {
        let name = system.file_name().unwrap_or_default();
        let link = self.sys.join("class/block").join(name);
        let place = match std::fs::read_link(&link) {
            Ok(place) => place.to_string_lossy().into_owned(),
            Err(error) => {
                self.admitted.clear();
                return vec![Logged::new(
                    Priority::Warning,
                    format!(
                        "the disk of the system cannot be told among the USB storage admitted to \
                         look for it, as {} cannot be read: {}; none is held again",
                        link.display(),
                        said(&error)
                    ),
                )];
            }
        };
        self.admitted
            .drain(..)
            .filter(|interface| !carries(interface, &place))
            .map(|interface| match interface.withdraw() {
                Ok(()) => Logged::new(
                    Priority::Notice,
                    format!(
                        "the USB interface {} holds no system and waits without a driver, as \
                         anything plugged in while the machine is locked does",
                        interface.name()
                    ),
                ),
                Err(error) => Logged::new(
                    Priority::Warning,
                    format!(
                        "the USB interface {} holds no system and could not be held again: {}",
                        interface.name(),
                        said(&error)
                    ),
                ),
            })
            .collect()
    }
}

/// Whether the disk at `place` lies below `interface`, or, for a hub,
/// below its device: a hub's children hang off the device, not the
/// interface.
fn carries(interface: &Interface, place: &str) -> bool {
    let device = interface.name().split(':').next().unwrap_or_default();
    interface.carries(place)
        || (interface.class().is_ok_and(|class| class == HUB)
            && place.split('/').any(|part| part == device))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_journal::Priority;

    use super::Search;
    use crate::peripherals::drivers::Families;

    /// A keyboard driver, the hub driver built into `usbcore`, and a
    /// storage driver that takes storage by its class and also a "keyboard"
    /// and a "hub" by their IDs.
    fn families() -> Families {
        Families::of(
            "alias usb:v*p*d*dc*dsc*dp*ic03isc*ip*in* usbhid\n\
             alias usb:v*p*d*dc*dsc*dp*ic08isc*ip*in* usb_storage\n\
             alias usb:v03EBp2002d*dc*dsc*dp*ic*isc*ip*in* usb_storage\n",
            "alias usb:v*p*d*dc*dsc*dp*ic09isc*ip*in* usbcore\n",
            "kernel/drivers/hid/usbhid/usbhid.ko:\nkernel/drivers/usb/storage/usb-storage.ko:\n",
            "kernel/drivers/usb/core/usbcore.ko\n",
        )
        .expect("the tables")
    }

    /// A search of the test's sysfs.
    fn a_search(sys: &Path) -> Search {
        Search::under(sys, families())
    }

    /// Lays `facts` in the device at `path` below the test's sysfs, linked
    /// from the bus as the kernel links it.
    fn device(sys: &Path, path: &str, facts: &[(&str, &str)]) {
        let name = path.rsplit('/').next().unwrap_or(path);
        let directory = sys.join("devices").join(path);
        std::fs::create_dir_all(&directory).expect("a device's directory");
        for (fact, value) in facts {
            std::fs::write(directory.join(fact), value).expect("a fact");
        }
        let bus = sys.join("bus/usb/devices");
        std::fs::create_dir_all(&bus).expect("the bus");
        std::os::unix::fs::symlink(format!("../../../devices/{path}"), bus.join(name))
            .expect("the bus's link");
    }

    /// A machine that started from a USB disk, with a stick, a keyboard, a
    /// hub, and a "keyboard" and a "hub" a storage driver would take beside
    /// it, everything held by the kernel.
    fn machine(sys: &Path, holding: &str) {
        std::fs::create_dir_all(sys.join("module/usbcore/parameters")).expect("a module");
        std::fs::write(
            sys.join("module/usbcore/parameters/authorized_default"),
            holding,
        )
        .expect("its parameter");
        let usb = "pci0000:00/0000:00:14.0/usb1";
        device(
            sys,
            usb,
            &[
                ("interface_authorized_default", "1\n"),
                ("authorized_default", "0\n"),
            ],
        );
        for (device_path, class, ids) in [
            ("1-1", "08", "v0781p5567"),
            ("1-2", "08", "v0781p5567"),
            ("1-3", "03", "v046DpC31C"),
            ("1-4", "09", "v05E3p0610"),
            ("1-5", "03", "v03EBp2002"),
            ("1-6", "09", "v03EBp2002"),
        ] {
            device(
                sys,
                &format!("{usb}/{device_path}"),
                &[("authorized", "0\n")],
            );
            let modalias = format!("usb:{ids}d0100dc00dsc00dp00ic{class}isc00ip00in00\n");
            device(
                sys,
                &format!("{usb}/{device_path}/{device_path}:1.0"),
                &[
                    ("authorized", "0\n"),
                    ("bInterfaceClass", class),
                    ("modalias", &modalias),
                ],
            );
        }
        std::fs::write(sys.join("bus/usb/drivers_probe"), "").expect("the probe");
        let block = sys.join("class/block");
        std::fs::create_dir_all(&block).expect("the block class");
        std::os::unix::fs::symlink(
            format!("../../devices/{usb}/1-1/1-1:1.0/host0/target0:0:0/0:0:0:0/block/sda/sda3"),
            block.join("sda3"),
        )
        .expect("the system's partition");
    }

    fn switch(sys: &Path, interface: &str) -> String {
        let device = interface.split(':').next().unwrap_or(interface);
        std::fs::read_to_string(
            sys.join("devices/pci0000:00/0000:00:14.0/usb1")
                .join(device)
                .join(interface)
                .join("authorized"),
        )
        .expect("its switch")
        .trim_ascii_end()
        .to_owned()
    }

    /// Verifies: REQ-PERIPHERAL-15. Technique: state-transition. Oracle: specification.
    /// State transition of a search -- held, admitted to be looked through, withdrawn but the
    /// system's; decision 0310, "the initramfs".
    #[test]
    fn the_search_looks_through_usb_storage_and_keeps_only_the_system_s() {
        let sys = tempfile::tempdir().expect("a directory");
        machine(sys.path(), "0\n");
        let mut search = a_search(sys.path());
        let said = search.admit();
        assert_eq!(
            said.iter()
                .map(|line| (line.priority, line.text.as_str()))
                .collect::<Vec<_>>(),
            [
                (
                    Priority::Info,
                    "the USB interface 1-1:1.0 is admitted to look for the system on"
                ),
                (
                    Priority::Info,
                    "the USB interface 1-2:1.0 is admitted to look for the system on"
                ),
                (
                    Priority::Info,
                    "the USB interface 1-6:1.0 is admitted to look for the system on"
                ),
            ]
        );
        assert_eq!(
            [
                "1-1:1.0", "1-2:1.0", "1-3:1.0", "1-4:1.0", "1-5:1.0", "1-6:1.0"
            ]
            .map(|name| switch(sys.path(), name)),
            ["1", "1", "1", "1", "0", "1"]
        );
        // A second round finds nothing more to admit.
        assert_eq!(search.admit(), []);
        let said = search.withdraw_all_but(Path::new("/dev/sda3"));
        assert_eq!(
            said.into_iter()
                .map(|line| (line.priority, line.text))
                .collect::<Vec<_>>(),
            ["1-2:1.0", "1-6:1.0"].map(|name| (
                Priority::Notice,
                format!(
                    "the USB interface {name} holds no system and waits without a driver, as \
                     anything plugged in while the machine is locked does"
                )
            ))
        );
        assert_eq!(switch(sys.path(), "1-1:1.0"), "1");
        assert_eq!(switch(sys.path(), "1-2:1.0"), "0");
        assert_eq!(switch(sys.path(), "1-6:1.0"), "0", "the lying hub's disk");
        assert_eq!(switch(sys.path(), "1-4:1.0"), "1", "a hub");
    }

    /// Verifies: REQ-PERIPHERAL-15. Technique: partition. Oracle: specification.
    /// The system behind a hub another driver would also take: the hub is
    /// kept, as its children hang off its device.
    #[test]
    fn a_hub_the_system_lies_behind_is_kept() {
        let sys = tempfile::tempdir().expect("a directory");
        machine(sys.path(), "0\n");
        let block = sys.path().join("class/block");
        std::fs::remove_file(block.join("sda3")).expect("removed");
        std::os::unix::fs::symlink(
            "../../devices/pci0000:00/0000:00:14.0/usb1/1-6/1-6.1/1-6.1:1.0/host0/target0:0:0/\
             0:0:0:0/block/sda/sda3",
            block.join("sda3"),
        )
        .expect("the system's partition");
        let mut search = a_search(sys.path());
        search.admit();
        let said = search.withdraw_all_but(Path::new("/dev/sda3"));
        assert_eq!(said.len(), 2, "{said:?}");
        assert_eq!(switch(sys.path(), "1-6:1.0"), "1");
        assert_eq!(switch(sys.path(), "1-1:1.0"), "0");
    }

    /// Verifies: REQ-PERIPHERAL-15. Technique: partition. Oracle: specification.
    /// Equivalence partitioning of the kernel's default; a kernel that holds nothing is left as it
    /// is.
    #[test]
    fn a_kernel_that_holds_nothing_is_left_as_it_is() {
        let sys = tempfile::tempdir().expect("a directory");
        machine(sys.path(), "-1\n");
        let mut search = a_search(sys.path());
        assert_eq!(search.admit(), []);
        assert_eq!(switch(sys.path(), "1-1:1.0"), "0");
        assert_eq!(search.withdraw_all_but(Path::new("/dev/sda3")), []);
    }

    /// Verifies: REQ-PERIPHERAL-14, REQ-PERIPHERAL-15. Technique: fault-injection. Oracle: specification.
    /// Fault injection -- a controller that cannot be held; decision 0310, "the service dies":
    /// every gate opened, said as critical.
    #[test]
    fn a_controller_that_cannot_be_held_opens_every_gate_and_says_so() {
        use std::os::unix::fs::PermissionsExt as _;
        // A switch that cannot be read, but written: every gate opens.
        let sys = tempfile::tempdir().expect("a directory");
        machine(sys.path(), "0\n");
        let unread = sys
            .path()
            .join("devices/pci0000:00/0000:00:14.0/usb1/interface_authorized_default");
        std::fs::set_permissions(&unread, std::fs::Permissions::from_mode(0o200))
            .expect("write-only");
        let said = a_search(sys.path()).admit();
        assert_eq!(said.len(), 1);
        assert_eq!(said[0].priority, Priority::Critical);
        assert!(
            said[0].text.contains("every USB device is admitted"),
            "{said:?}"
        );
        assert_eq!(switch(sys.path(), "1-5:1.0"), "1");
        let sys = tempfile::tempdir().expect("a directory");
        machine(sys.path(), "0\n");
        std::fs::remove_file(
            sys.path()
                .join("devices/pci0000:00/0000:00:14.0/usb1/interface_authorized_default"),
        )
        .expect("removed");
        let mut search = a_search(sys.path());
        let said = search.admit();
        assert_eq!(said.len(), 1);
        assert_eq!(said[0].priority, Priority::Critical);
        assert!(
            said[0]
                .text
                .starts_with("a USB controller's interfaces could not be held")
        );
        // The controller's own switch is gone, so opening it fails as well;
        // every other gate is opened all the same.
        assert!(
            said[0].text.contains("opening every gate failed as well"),
            "{said:?}"
        );
        assert_eq!(switch(sys.path(), "1-3:1.0"), "1");
        assert_eq!(switch(sys.path(), "1-2:1.0"), "1");
        std::fs::remove_file(
            sys.path()
                .join("module/usbcore/parameters/authorized_default"),
        )
        .expect("removed");
        std::fs::create_dir(
            sys.path()
                .join("module/usbcore/parameters/authorized_default"),
        )
        .expect("a directory");
        let said = a_search(sys.path()).admit();
        assert_eq!(said, []);
    }

    /// Verifies: REQ-PERIPHERAL-15. Technique: fault-injection. Oracle: specification.
    /// Fault injection of a probe and a withdrawal the kernel refuses; each said as a warning.
    #[test]
    fn a_refused_probe_and_a_refused_withdrawal_are_each_said() {
        let sys = tempfile::tempdir().expect("a directory");
        machine(sys.path(), "0\n");
        std::fs::remove_file(sys.path().join("bus/usb/drivers_probe")).expect("removed");
        std::fs::create_dir(sys.path().join("bus/usb/drivers_probe")).expect("a directory");
        let mut search = a_search(sys.path());
        let said = search.admit();
        assert!(
            said.iter().all(|line| line.priority == Priority::Warning),
            "{said:?}"
        );
        assert_eq!(said.len(), 5);
        let sys = tempfile::tempdir().expect("a directory");
        machine(sys.path(), "0\n");
        let mut search = a_search(sys.path());
        search.admit();
        let switch = sys
            .path()
            .join("devices/pci0000:00/0000:00:14.0/usb1/1-2/1-2:1.0/authorized");
        std::fs::remove_file(&switch).expect("removed");
        std::fs::create_dir(&switch).expect("a directory");
        let said = search.withdraw_all_but(Path::new("/dev/sda3"));
        assert_eq!(said.len(), 2, "{said:?}");
        assert_eq!(said[0].priority, Priority::Warning);
        assert!(
            said[0].text.starts_with(
                "the USB interface 1-2:1.0 holds no system and could not be held again"
            ),
            "{said:?}"
        );
        assert_eq!(said[1].priority, Priority::Notice);
    }

    /// Verifies: REQ-PERIPHERAL-15. Technique: fault-injection. Oracle: specification.
    /// The system's partition whose link cannot be read: no disk can be told
    /// from the system's, so none is withdrawn, and that is said.
    #[test]
    fn a_system_that_cannot_be_told_withdraws_nothing() {
        let sys = tempfile::tempdir().expect("a directory");
        machine(sys.path(), "0\n");
        let mut search = a_search(sys.path());
        search.admit();
        let said = search.withdraw_all_but(Path::new("/dev/sdb1"));
        assert_eq!(said.len(), 1);
        assert_eq!(said[0].priority, Priority::Warning);
        assert!(said[0].text.ends_with("none is held again"), "{said:?}");
        assert_eq!(switch(sys.path(), "1-1:1.0"), "1");
        assert_eq!(switch(sys.path(), "1-2:1.0"), "1");
        assert_eq!(search.withdraw_all_but(Path::new("/dev/sda3")), []);
    }

    /// Verifies: REQ-PERIPHERAL-15. Technique: fault-injection. Oracle: specification.
    /// A device whose configuration the kernel refuses, and an interface that
    /// says nothing of itself: each is passed by, and the search goes on.
    #[test]
    fn what_cannot_be_configured_or_read_is_passed_by() {
        use std::os::unix::fs::PermissionsExt as _;
        let sys = tempfile::tempdir().expect("a directory");
        machine(sys.path(), "0\n");
        let usb = sys.path().join("devices/pci0000:00/0000:00:14.0/usb1");
        std::fs::set_permissions(
            usb.join("1-1/authorized"),
            std::fs::Permissions::from_mode(0o400),
        )
        .expect("read-only");
        std::fs::remove_file(usb.join("1-2/1-2:1.0/modalias")).expect("removed");
        let said = a_search(sys.path()).admit();
        assert_eq!(switch(sys.path(), "1-1:1.0"), "0");
        assert_eq!(switch(sys.path(), "1-2:1.0"), "0");
        assert_eq!(switch(sys.path(), "1-3:1.0"), "1");
        assert_eq!(
            said.iter()
                .map(|line| (line.priority, line.text.as_str()))
                .collect::<Vec<_>>(),
            [(
                Priority::Info,
                "the USB interface 1-6:1.0 is admitted to look for the system on"
            )]
        );
    }
}
