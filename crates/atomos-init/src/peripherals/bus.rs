// SPDX-License-Identifier: Apache-2.0

//! The kernel's switches of the USB bus, in sysfs
//! (`Documentation/usb/authorization.rst`, `Documentation/ABI/testing/sysfs-bus-usb`):
//! read and moved under a root that is `/sys` on a machine and a directory
//! of a test's own in the tests.
//!
//! - `usbcore`'s parameter `authorized_default`, `0` from the image's
//!   command line, holds every new device unconfigured: [`Bus::holding`].
//! - Each controller's root hub has `interface_authorized_default`, `1`
//!   until it is written: an interface of a device authorised below a
//!   controller still at `1` would bind at once, so every controller is set
//!   to `0` before any device below it is authorised ([`Bus::hold_controllers`]).
//! - A device's `authorized` configures it; an interface's `authorized`
//!   lets a driver bind it, and the bus's `drivers_probe` binds it then --
//!   authorising an interface alone probes nothing (the study's B9.3).
//!
//! **Each device and interface is opened once, as a directory**, and every
//! fact is read and every switch written through that handle: a device
//! unplugged and another plugged into the same port takes the same name,
//! and a write by name could reach the second with the first's decision.
//! Through the handle of a device that is gone, the kernel refuses the
//! write.

use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use atomos_syscall::fs::{Mode, OFlags, openat};

/// Where the bus's devices are, below the root.
const DEVICES: &str = "bus/usb/devices";

/// Where an interface is named to be bound, below the root.
const PROBE: &str = "bus/usb/drivers_probe";

/// `usbcore`'s default for new devices, below the root.
const PARAMETER: &str = "module/usbcore/parameters/authorized_default";

/// What the kernel writes for a switch that is on.
const ON: &[u8] = b"1";

/// What the kernel writes for a switch that is off.
const OFF: &[u8] = b"0";

/// The USB bus of a machine, under its sysfs.
#[derive(Debug, Clone)]
pub struct Bus {
    root: PathBuf,
}

impl Bus {
    /// The bus under `sys`: `/sys` on a machine.
    #[must_use]
    pub fn under(sys: &Path) -> Self {
        Self {
            root: sys.to_owned(),
        }
    }

    /// Whether the kernel holds every new device: `usbcore` loaded with
    /// `authorized_default` `0`. Where it is not loaded yet, or holds
    /// nothing, there is nothing to decide.
    #[must_use]
    pub fn holding(&self) -> bool {
        std::fs::read(self.root.join(PARAMETER)).is_ok_and(|value| value.trim_ascii() == OFF)
    }

    /// Every controller's interfaces held by default: its root hub's
    /// `interface_authorized_default` written `0` where it is not. The
    /// controllers written, by their root hub's name.
    ///
    /// # Errors
    ///
    /// The first controller whose switch could not be read or written,
    /// after every other was tried.
    pub fn hold_controllers(&self) -> Result<Vec<String>, io::Error> {
        let mut written = Vec::new();
        let mut failed = None;
        for name in self.names().into_iter().filter(|name| root_hub(name)) {
            let directory = match opened(&self.root.join(DEVICES).join(&name)) {
                Ok(directory) => directory,
                // A controller gone since the listing holds nothing to hold.
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => {
                    failed = failed.or(Some(error));
                    continue;
                }
            };
            let held = read(&directory, "interface_authorized_default").and_then(|value| {
                if value.trim_ascii() == OFF {
                    return Ok(false);
                }
                write(&directory, "interface_authorized_default", OFF).map(|()| true)
            });
            match held {
                Ok(true) => written.push(name),
                Ok(false) => {}
                Err(error) => failed = failed.or(Some(error)),
            }
        }
        failed.map_or(Ok(written), Err)
    }

    /// Every gate opened, where the decision cannot be made at all
    /// (decision 0310, "the service dies"): `usbcore`'s default for
    /// controllers still to come, each controller's defaults for its
    /// devices and their interfaces, every device configured and every held
    /// interface admitted. Every write is tried.
    ///
    /// # Errors
    ///
    /// The first write the kernel refused, after every other was tried.
    pub fn open(&self) -> Result<(), io::Error> {
        let mut failed = std::fs::write(self.root.join(PARAMETER), ON).err();
        let mut tried = |result: Result<(), io::Error>| {
            if let Err(error) = result {
                failed.get_or_insert(error);
            }
        };
        for name in self.names().into_iter().filter(|name| root_hub(name)) {
            tried(
                opened(&self.root.join(DEVICES).join(&name)).and_then(|directory| {
                    write(&directory, "interface_authorized_default", ON)?;
                    write(&directory, "authorized_default", ON)
                }),
            );
        }
        for device in self.devices() {
            if !device.configured().unwrap_or(true) {
                tried(device.configure());
            }
            for interface in device.interfaces() {
                if !interface.admitted().unwrap_or(true) {
                    tried(self.admit(&interface));
                }
            }
        }
        failed.map_or(Ok(()), Err)
    }

    /// The controllers on the bus, by their root hub's name, each opened as
    /// it is now -- the directory below which every switch of the devices on
    /// it is -- sorted; one gone between the listing and its opening is not
    /// among them.
    #[must_use]
    pub fn controllers(&self) -> Vec<(String, OwnedFd)> {
        self.names()
            .into_iter()
            .filter(|name| root_hub(name))
            .filter_map(|name| {
                let directory = opened(&self.root.join(DEVICES).join(&name)).ok()?;
                Some((name, directory))
            })
            .collect()
    }

    /// The bus's `drivers_probe`, which an interface is named to be bound
    /// to: the one switch of the bus's own that is written.
    #[must_use]
    pub fn probe(&self) -> PathBuf {
        self.root.join(PROBE)
    }

    /// `usbcore`'s default for new devices, which only [`Bus::open`] writes.
    #[must_use]
    pub fn parameter(&self) -> PathBuf {
        self.root.join(PARAMETER)
    }

    /// The devices on the bus, root hubs aside, each opened as it is now;
    /// one gone between the listing and its opening is not among them.
    #[must_use]
    pub fn devices(&self) -> Vec<Device> {
        self.names()
            .into_iter()
            .filter(|name| !root_hub(name) && !name.contains(':'))
            .filter_map(|name| {
                let path = self.root.join(DEVICES).join(&name);
                let directory = opened(&path).ok()?;
                Some(Device {
                    name,
                    path,
                    directory,
                })
            })
            .collect()
    }

    /// The interface `interface` bound to its driver: written to the bus's
    /// `drivers_probe`, after it is authorised.
    ///
    /// # Errors
    ///
    /// Where the kernel refuses to authorise or to probe it.
    pub fn admit(&self, interface: &Interface) -> Result<(), io::Error> {
        write(&interface.directory, "authorized", ON)?;
        // A probe that finds no driver is no error to the kernel: the
        // interface stays authorised, and the driver loaded later binds it.
        std::fs::write(self.root.join(PROBE), interface.name.as_bytes())
    }

    /// The names under the bus's `devices`, sorted: a hub before what
    /// hangs off it.
    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.root.join(DEVICES))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect();
        names.sort_by(|left, right| left.len().cmp(&right.len()).then(left.cmp(right)));
        names
    }
}

/// A device on the bus, opened.
#[derive(Debug)]
pub struct Device {
    name: String,
    path: PathBuf,
    directory: OwnedFd,
}

impl Device {
    /// Its name on the bus: `1-2.3`, the bus and the ports to it.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether it is configured.
    ///
    /// # Errors
    ///
    /// Where its switch does not read as one, or it is gone.
    pub fn configured(&self) -> Result<bool, io::Error> {
        switch(&read(&self.directory, "authorized")?)
    }

    /// Configured: its interfaces made, each held until it is decided.
    ///
    /// # Errors
    ///
    /// Where the kernel refuses, or it is gone.
    pub fn configure(&self) -> Result<(), io::Error> {
        write(&self.directory, "authorized", ON)
    }

    /// Whether it is fixed in the machine: its port hard-wired, as the
    /// firmware describes it, and the device not removable from it.
    #[must_use]
    pub fn built_in(&self) -> bool {
        let fact = |name| read(&self.directory, name).ok();
        fact("port/connect_type").is_some_and(|value| value.trim_ascii() == b"hardwired")
            && fact("removable").is_some_and(|value| value.trim_ascii() == b"fixed")
    }

    /// Where it is plugged in: its path below `/sys/devices`, the controller
    /// and every port to it, which a new boot gives the same controller.
    ///
    /// # Errors
    ///
    /// Where its link cannot be read.
    pub fn port(&self) -> Result<String, io::Error> {
        let target = std::fs::read_link(&self.path)?;
        let text = target.to_string_lossy();
        Ok(text
            .split_once("devices/")
            .map_or(text.as_ref(), |(_, port)| port)
            .to_owned())
    }

    /// What it says it is: its descriptors as the kernel keeps them, and its
    /// serial number, which a clone must copy too. Nothing a device cannot
    /// forge.
    ///
    /// # Errors
    ///
    /// Where its descriptors cannot be read, or it is gone.
    pub fn identity(&self) -> Result<Vec<u8>, io::Error> {
        let mut identity = read(&self.directory, "descriptors")?;
        identity.push(0);
        identity.extend(read(&self.directory, "serial").unwrap_or_default());
        Ok(identity)
    }

    /// Its interfaces as the kernel made them for the configuration it
    /// chose, each opened; none where it is not configured.
    #[must_use]
    pub fn interfaces(&self) -> Vec<Interface> {
        let prefix = format!("{}:", self.name);
        let mut names: Vec<String> = std::fs::read_dir(&self.path)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| name.starts_with(&prefix))
            .collect();
        names.sort();
        names
            .into_iter()
            .filter_map(|name| {
                let directory = openat(
                    &self.directory,
                    name.as_str(),
                    OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .ok()?;
                Some(Interface { name, directory })
            })
            .collect()
    }
}

/// An interface of a device, opened: what a driver binds.
#[derive(Debug)]
pub struct Interface {
    name: String,
    directory: OwnedFd,
}

impl Interface {
    /// Its name on the bus: `1-2.3:1.0`, its device's, the configuration
    /// and its number.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether a driver may bind it.
    ///
    /// # Errors
    ///
    /// Where its switch does not read as one, or it is gone.
    pub fn admitted(&self) -> Result<bool, io::Error> {
        switch(&read(&self.directory, "authorized")?)
    }

    /// Its class code, `bInterfaceClass`, as the kernel writes it in
    /// hexadecimal.
    ///
    /// # Errors
    ///
    /// Where it does not read as one byte in hexadecimal.
    pub fn class(&self) -> Result<u8, io::Error> {
        hexadecimal(&read(&self.directory, "bInterfaceClass")?)
    }

    /// Its number, `bInterfaceNumber`.
    ///
    /// # Errors
    ///
    /// As [`Interface::class`].
    pub fn number(&self) -> Result<u8, io::Error> {
        hexadecimal(&read(&self.directory, "bInterfaceNumber")?)
    }

    /// The `modalias` the kernel matches drivers by.
    ///
    /// # Errors
    ///
    /// Where it cannot be read or is no text.
    pub fn modalias(&self) -> Result<String, io::Error> {
        String::from_utf8(read(&self.directory, "modalias")?)
            .map(|text| text.trim_ascii_end().to_owned())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
    }

    /// Its driver taken away again and the interface held: what a disk that
    /// was looked through for the system and does not hold it becomes.
    ///
    /// # Errors
    ///
    /// Where the kernel refuses, or it is gone.
    pub fn withdraw(&self) -> Result<(), io::Error> {
        write(&self.directory, "authorized", OFF)
    }

    /// Whether `path`, a device's place below `/sys/devices`, lies below this
    /// interface: a disk the interface carries.
    #[must_use]
    pub fn carries(&self, path: &str) -> bool {
        path.split('/').any(|part| part == self.name)
    }
}

/// Whether a name on the bus is a controller's root hub: `usb1`.
fn root_hub(name: &str) -> bool {
    name.strip_prefix("usb").is_some_and(|number| {
        !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// The directory at `path`, opened as a handle to act through.
fn opened(path: &Path) -> Result<OwnedFd, io::Error> {
    atomos_syscall::fs::open(
        path,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)
}

/// The attribute `name` of the opened directory, whole.
fn read(directory: &OwnedFd, name: &str) -> Result<Vec<u8>, io::Error> {
    let file = openat(
        directory,
        name,
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let mut value = Vec::new();
    File::from(file).read_to_end(&mut value)?;
    Ok(value)
}

/// `value` written to the attribute `name` of the opened directory, at once.
fn write(directory: &OwnedFd, name: &str, value: &[u8]) -> Result<(), io::Error> {
    let file = openat(
        directory,
        name,
        OFlags::WRONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    File::from(file).write_all(value)
}

/// A switch as the kernel writes one: `0` or `1`, a line's end after.
fn switch(value: &[u8]) -> Result<bool, io::Error> {
    match value.trim_ascii() {
        b"1" => Ok(true),
        b"0" => Ok(false),
        _ => Err(io::Error::from(io::ErrorKind::InvalidData)),
    }
}

/// One byte as the kernel writes it in hexadecimal: two digits.
fn hexadecimal(value: &[u8]) -> Result<u8, io::Error> {
    std::str::from_utf8(value.trim_ascii())
        .ok()
        .filter(|digits| digits.len() == 2)
        .and_then(|digits| u8::from_str_radix(digits, 16).ok())
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::Bus;

    /// A device of the test's sysfs: its directory under `devices/`, linked
    /// from the bus as the kernel links it, with `facts` written.
    fn device(sys: &Path, path: &str, facts: &[(&str, &str)]) {
        let name = path.rsplit('/').next().unwrap_or(path);
        let directory = sys.join("devices").join(path);
        std::fs::create_dir_all(&directory).expect("a device's directory");
        for (fact, value) in facts {
            let file = directory.join(fact);
            std::fs::create_dir_all(file.parent().expect("a parent")).expect("its directory");
            std::fs::write(file, value).expect("a fact");
        }
        let bus = sys.join("bus/usb/devices");
        std::fs::create_dir_all(&bus).expect("the bus");
        let depth = 3;
        let target = format!("{}devices/{path}", "../".repeat(depth));
        std::os::unix::fs::symlink(target, bus.join(name)).expect("the bus's link");
    }

    /// A machine's sysfs as the tests lay it: a controller, a keyboard
    /// built in, a stick on a hub, the probe and the parameter.
    fn machine(sys: &Path, holding: &str) {
        std::fs::create_dir_all(sys.join("module/usbcore/parameters")).expect("a module");
        std::fs::write(
            sys.join("module/usbcore/parameters/authorized_default"),
            holding,
        )
        .expect("its parameter");
        let controller = "pci0000:00/0000:00:14.0/usb1";
        device(
            sys,
            controller,
            &[
                ("authorized", "1\n"),
                ("interface_authorized_default", "1\n"),
            ],
        );
        device(
            sys,
            &format!("{controller}/1-1"),
            &[
                ("authorized", "1\n"),
                ("removable", "fixed\n"),
                ("port/connect_type", "hardwired\n"),
                ("descriptors", "keyboard"),
            ],
        );
        device(
            sys,
            &format!("{controller}/1-1/1-1:1.0"),
            &[
                ("authorized", "0\n"),
                ("bInterfaceClass", "03\n"),
                ("bInterfaceNumber", "00\n"),
                (
                    "modalias",
                    "usb:v046DpC31Cd6400dc00dsc00dp00ic03isc01ip01in00\n",
                ),
            ],
        );
        device(
            sys,
            &format!("{controller}/1-2"),
            &[
                ("authorized", "0\n"),
                ("removable", "removable\n"),
                ("port/connect_type", "hotplug\n"),
                ("descriptors", "stick"),
                ("serial", "4C530001\n"),
            ],
        );
        std::fs::write(sys.join("bus/usb/drivers_probe"), "").expect("the probe");
    }

    /// Verifies: decision 0310 (the service writes below the controllers and
    /// the bus's probe alone). Technique: partition -- controllers among the
    /// bus's names, one gone, devices and interfaces. Oracle: the kernel's
    /// sysfs layout, `Documentation/ABI/testing/sysfs-bus-usb`.
    #[test]
    fn the_controllers_are_the_root_hubs_each_opened_and_the_bus_s_switches_are_named() {
        use std::os::unix::fs::MetadataExt as _;
        let sys = tempfile::tempdir().expect("a directory");
        machine(sys.path(), "0\n");
        std::os::unix::fs::symlink(
            "../../../devices/pci0000:00/0000:00:15.0/usb2",
            sys.path().join("bus/usb/devices/usb2"),
        )
        .expect("a link to nothing");
        let bus = Bus::under(sys.path());
        let controllers = bus.controllers();
        let names: Vec<&str> = controllers.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["usb1"]);
        let (_, handle) = controllers.into_iter().next().expect("one");
        let opened = std::fs::File::from(handle).metadata().expect("its facts");
        let directory = std::fs::metadata(sys.path().join("devices/pci0000:00/0000:00:14.0/usb1"))
            .expect("the controller's directory");
        assert_eq!(opened.ino(), directory.ino());
        assert_eq!(bus.probe(), sys.path().join("bus/usb/drivers_probe"));
        assert_eq!(
            bus.parameter(),
            sys.path()
                .join("module/usbcore/parameters/authorized_default")
        );
    }

    /// Verifies: REQ-PERIPHERAL-4. Technique: state-transition. Oracle: specification.
    /// State transition of each controller's interface default, from the kernel's `1` to `0`, and a
    /// second pass that finds nothing to write; the kernel's authorisation document.
    #[test]
    fn every_controller_holds_its_interfaces_before_any_device_below_it_is_authorised() {
        let sys = tempfile::tempdir().expect("a directory");
        machine(sys.path(), "0\n");
        let bus = Bus::under(sys.path());
        assert!(bus.holding());
        assert_eq!(bus.hold_controllers().expect("held"), ["usb1"]);
        assert_eq!(
            std::fs::read_to_string(
                sys.path()
                    .join("devices/pci0000:00/0000:00:14.0/usb1/interface_authorized_default")
            )
            .expect("the switch")
            .trim_ascii_end(),
            "0"
        );
        assert_eq!(bus.hold_controllers().expect("held"), Vec::<String>::new());
        // A controller gone between the listing and its opening holds
        // nothing, and is no failure.
        std::os::unix::fs::symlink(
            "../../../devices/pci0000:00/0000:00:15.0/usb2",
            sys.path().join("bus/usb/devices/usb2"),
        )
        .expect("a link to nothing");
        assert_eq!(bus.hold_controllers().expect("held"), Vec::<String>::new());
        // A controller's place that is no directory cannot be held.
        std::fs::write(sys.path().join("devices/usb3"), "").expect("a file");
        std::os::unix::fs::symlink(
            "../../../devices/usb3",
            sys.path().join("bus/usb/devices/usb3"),
        )
        .expect("a link to a file");
        assert!(bus.hold_controllers().is_err());
    }

    /// Verifies: REQ-PERIPHERAL-4. Technique: partition. Oracle: specification.
    /// Equivalence partitioning of `usbcore`'s parameter; the kernel's authorisation document --
    /// only `0` holds new devices.
    #[test]
    fn only_a_kernel_that_holds_new_devices_is_holding() {
        for (written, holding) in [
            ("0\n", true),
            ("-1\n", false),
            ("1\n", false),
            ("2\n", false),
        ] {
            let sys = tempfile::tempdir().expect("a directory");
            machine(sys.path(), written);
            assert_eq!(Bus::under(sys.path()).holding(), holding, "{written}");
        }
        let none = tempfile::tempdir().expect("a directory");
        assert!(!Bus::under(none.path()).holding());
    }

    /// Verifies: REQ-PERIPHERAL-1, REQ-PERIPHERAL-18. Technique: partition. Oracle: specification.
    /// The facts of each device read through its handle; the files laid.
    #[test]
    fn each_device_says_its_facts_through_its_own_handle() {
        let sys = tempfile::tempdir().expect("a directory");
        machine(sys.path(), "0\n");
        let bus = Bus::under(sys.path());
        let devices = bus.devices();
        let names: Vec<&str> = devices.iter().map(super::Device::name).collect();
        assert_eq!(names, ["1-1", "1-2"]);
        let (keyboard, stick) = (&devices[0], &devices[1]);
        assert!(keyboard.built_in());
        assert!(!stick.built_in());
        assert!(keyboard.configured().expect("its switch"));
        assert!(!stick.configured().expect("its switch"));
        assert_eq!(
            stick.port().expect("its port"),
            "pci0000:00/0000:00:14.0/usb1/1-2"
        );
        assert_eq!(
            stick.identity().expect("its identity"),
            b"stick\x004C530001\n"
        );
        assert_eq!(keyboard.identity().expect("its identity"), b"keyboard\x00");
        stick.configure().expect("authorised");
        assert!(stick.configured().expect("its switch"));
        let interfaces = keyboard.interfaces();
        assert_eq!(interfaces.len(), 1);
        let interface = &interfaces[0];
        assert_eq!(interface.name(), "1-1:1.0");
        assert_eq!(interface.class().expect("its class"), 0x03);
        assert_eq!(interface.number().expect("its number"), 0);
        assert_eq!(
            interface.modalias().expect("its modalias"),
            "usb:v046DpC31Cd6400dc00dsc00dp00ic03isc01ip01in00"
        );
        assert!(!interface.admitted().expect("its switch"));
        bus.admit(interface).expect("admitted");
        assert!(interface.admitted().expect("its switch"));
        assert_eq!(
            std::fs::read_to_string(sys.path().join("bus/usb/drivers_probe")).expect("the probe"),
            "1-1:1.0"
        );
        interface.withdraw().expect("withdrawn");
        assert!(!interface.admitted().expect("its switch"));
        assert!(interface.carries(
            "pci0000:00/0000:00:14.0/usb1/1-1/1-1:1.0/host0/target0:0:0/0:0:0:0/block/sda"
        ));
        assert!(!interface.carries("pci0000:00/0000:00:14.0/usb1/1-2/1-2:1.0/host1"));
        assert_eq!(stick.interfaces().len(), 0);
    }

    /// Verifies: REQ-PERIPHERAL-14. Technique: state-transition, fault-injection. Oracle: specification.
    /// State transition of every gate from held to open, and fault injection of a switch the kernel
    /// refuses; decision 0310, "the service dies": every device allowed.
    #[test]
    fn opening_every_gate_admits_every_device_and_every_controller_to_come() {
        let sys = tempfile::tempdir().expect("a directory");
        machine(sys.path(), "0\n");
        let controller = sys.path().join("devices/pci0000:00/0000:00:14.0/usb1");
        std::fs::write(controller.join("authorized_default"), "0\n").expect("a default");
        let bus = Bus::under(sys.path());
        bus.open().expect("opened");
        assert!(!bus.holding());
        let read = |path: &Path| {
            std::fs::read_to_string(path)
                .expect("a switch")
                .trim_ascii_end()
                .to_owned()
        };
        assert_eq!(read(&controller.join("authorized_default")), "1");
        assert_eq!(read(&controller.join("interface_authorized_default")), "1");
        assert_eq!(read(&controller.join("1-2/authorized")), "1");
        assert_eq!(read(&controller.join("1-1/1-1:1.0/authorized")), "1");
        std::fs::remove_file(controller.join("authorized_default")).expect("removed");
        std::fs::write(controller.join("1-1/1-1:1.0/authorized"), "0\n").expect("held again");
        assert!(bus.open().is_err());
        assert_eq!(
            read(&controller.join("1-1/1-1:1.0/authorized")),
            "1",
            "every other write tried"
        );
    }

    /// Verifies: REQ-PERIPHERAL-4. Technique: fault-injection. Oracle: specification.
    /// Fault injection -- switches and codes the kernel never writes, a device gone; an error,
    /// never a guess.
    #[test]
    fn what_the_kernel_never_writes_is_an_error() {
        let sys = tempfile::tempdir().expect("a directory");
        machine(sys.path(), "0\n");
        let controller = "devices/pci0000:00/0000:00:14.0/usb1";
        std::fs::write(sys.path().join(controller).join("1-1/authorized"), "yes\n")
            .expect("written");
        std::fs::write(
            sys.path()
                .join(controller)
                .join("1-1/1-1:1.0/bInterfaceClass"),
            "3\n",
        )
        .expect("written");
        std::fs::write(
            sys.path()
                .join(controller)
                .join("1-1/1-1:1.0/bInterfaceNumber"),
            "zz\n",
        )
        .expect("written");
        std::fs::write(
            sys.path().join(controller).join("1-1/1-1:1.0/modalias"),
            [0xFF_u8],
        )
        .expect("written");
        let bus = Bus::under(sys.path());
        let devices = bus.devices();
        let keyboard = &devices[0];
        assert!(keyboard.configured().is_err());
        let interface = &keyboard.interfaces()[0];
        assert!(interface.class().is_err());
        assert!(interface.number().is_err());
        assert!(interface.modalias().is_err());
        std::fs::remove_file(sys.path().join(controller).join("1-2/descriptors")).expect("removed");
        assert!(devices[1].identity().is_err());
        std::fs::remove_file(sys.path().join("bus/usb/devices/1-2")).expect("removed");
        assert!(devices[1].port().is_err());
        std::fs::remove_file(
            sys.path()
                .join(controller)
                .join("interface_authorized_default"),
        )
        .expect("removed");
        assert!(bus.hold_controllers().is_err());
    }
}
