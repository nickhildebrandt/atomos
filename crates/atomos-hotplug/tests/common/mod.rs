// SPDX-License-Identifier: Apache-2.0

//! A machine's sysfs as the kernel lays the USB bus out, in a test's own
//! directory: a controller, devices plugged and unplugged on its ports,
//! their interfaces made as the kernel makes them once a device is
//! configured -- and the kernel's tables of its modules beside it; and
//! what the service said, read by its messages' identities.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

pub(crate) mod logind;

use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use atomos_hotplug::kernel;
use atomos_hotplug::program::Announcements;
use atomos_journal::entry::FieldName;
use atomos_journal::{Priority, Recorded};
use atomos_testkit::timeout::Timeout;

/// Whether `entry` is an instance of `message` at `priority` whose fields
/// hold each of `fields` (decision 0256: a test matches an identity, never
/// prose).
pub(crate) fn is(
    entry: &Recorded,
    message: &atomos_catalogue::Entry,
    priority: Priority,
    fields: &[(FieldName, &str)],
) -> bool {
    entry.message.is_some_and(|said| said.id == message.id)
        && entry.priority == priority
        && fields.iter().all(|(name, value)| {
            entry
                .fields
                .iter()
                .any(|(held, its)| held == name.word() && its == value)
        })
}

/// Whether any of `entries` [`is`] an instance of `message` at `priority`
/// with `fields`.
pub(crate) fn said(
    entries: &[Recorded],
    message: &atomos_catalogue::Entry,
    priority: Priority,
    fields: &[(FieldName, &str)],
) -> bool {
    entries
        .iter()
        .any(|entry| is(entry, message, priority, fields))
}

/// The controller every device of the tests hangs off.
pub(crate) const CONTROLLER: &str = "pci0000:00/0000:00:14.0/usb1";

/// The kernel's tables of its modules, as Debian 6.12's lines read for the
/// drivers the tests match.
pub(crate) const ALIAS: &str = "\
alias usb:v*p*d*dc*dsc*dp*ic03isc*ip*in* usbhid
alias usb:v03EBp2002d*dc*dsc*dp*ic*isc*ip*in* usb_storage
alias usb:v*p*d*dc*dsc*dp*ic08isc06ip50in* usb_storage
alias usb:v1234p5678d*dc*dsc*dp*ic*isc*ip*in01* usb_storage
";

/// The hub driver, built into `usbcore`.
pub(crate) const BUILTIN_ALIAS: &str = "alias usb:v*p*d*dc*dsc*dp*ic09isc*ip*in* usbcore\n";

/// Where the built-in modules lie.
pub(crate) const BUILTIN: &str = "kernel/drivers/usb/core/usbcore.ko\n";

/// Where each of the tables' modules lies.
pub(crate) const DEPENDENCIES: &str = "\
kernel/drivers/hid/usbhid/usbhid.ko.xz:
kernel/drivers/usb/storage/usb-storage.ko.xz:
";

/// A kind of device the tests plug in: its descriptors and its one
/// interface's class and modalias.
#[derive(Clone, Copy)]
pub(crate) struct Kind {
    pub(crate) descriptors: &'static str,
    pub(crate) class: &'static str,
    pub(crate) modalias: &'static str,
}

/// A keyboard.
pub(crate) const KEYBOARD: Kind = Kind {
    descriptors: "keyboard",
    class: "03",
    modalias: "usb:v046DpC31Cd6400dc00dsc00dp00ic03isc01ip01in00",
};

/// A stick.
pub(crate) const STICK: Kind = Kind {
    descriptors: "stick",
    class: "08",
    modalias: "usb:v0781p5567d0100dc00dsc00dp00ic08isc06ip50in00",
};

/// A HID interface that usb-storage takes as well (the study's C6).
pub(crate) const LYING: Kind = Kind {
    descriptors: "lying",
    class: "03",
    modalias: "usb:v03EBp2002d0100dc00dsc00dp00ic03isc00ip00in00",
};

/// A hub.
pub(crate) const HUB: Kind = Kind {
    descriptors: "hub",
    class: "09",
    modalias: "usb:v05E3p0610d0100dc09dsc00dp01ic09isc00ip00in00",
};

/// A "hub" usb-storage takes by its IDs (the review's C1).
pub(crate) const LYING_HUB: Kind = Kind {
    descriptors: "lying hub",
    class: "09",
    modalias: "usb:v03EBp2002d0100dc09dsc00dp00ic09isc02ip00in00",
};

/// A keyboard whose second interface usb-storage takes by its IDs.
pub(crate) const COMPOSITE: [Kind; 2] = [
    Kind {
        descriptors: "composite",
        class: "03",
        modalias: "usb:v1234p5678d0100dc00dsc00dp00ic03isc01ip01in00",
    },
    Kind {
        descriptors: "composite",
        class: "03",
        modalias: "usb:v1234p5678d0100dc00dsc00dp00ic03isc00ip00in01",
    },
];

/// A test's machine, in the kit's directory (§5d rule 31), whose path is
/// short wherever it lies: systemd's socket is bound in it.
pub(crate) struct Machine {
    pub(crate) directory: atomos_testkit::shallow::Directory,
}

impl Machine {
    /// A machine whose kernel holds new devices, with its controller.
    pub(crate) fn new() -> Self {
        let directory = atomos_testkit::shallow::directory("hotplug-machine")
            .expect("a directory of the test's own");
        let sys = directory.path().join("sys");
        std::fs::create_dir_all(sys.join("module/usbcore/parameters")).expect("a module");
        std::fs::write(
            sys.join("module/usbcore/parameters/authorized_default"),
            "0\n",
        )
        .expect("its parameter");
        let machine = Self { directory };
        machine.lay(
            CONTROLLER,
            &[
                ("authorized", "1\n"),
                ("authorized_default", "0\n"),
                ("interface_authorized_default", "1\n"),
            ],
        );
        std::fs::write(sys.join("bus/usb/drivers_probe"), "").expect("the probe");
        let modules = machine.modules();
        std::fs::create_dir_all(&modules).expect("the modules");
        std::fs::write(modules.join("modules.alias"), ALIAS).expect("the aliases");
        std::fs::write(modules.join("modules.dep"), DEPENDENCIES).expect("the dependencies");
        std::fs::write(modules.join("modules.builtin.alias"), BUILTIN_ALIAS)
            .expect("the built-in aliases");
        std::fs::write(modules.join("modules.builtin"), BUILTIN).expect("the built-in modules");
        machine
    }

    /// Its sysfs.
    pub(crate) fn sys(&self) -> PathBuf {
        self.directory.path().join("sys")
    }

    /// Its runtime directory.
    pub(crate) fn runtime(&self) -> PathBuf {
        self.directory.path().join("run")
    }

    /// Its kernel's modules.
    pub(crate) fn modules(&self) -> PathBuf {
        self.directory.path().join("modules")
    }

    /// A device of `kind` plugged into `port` of the controller, held as
    /// the kernel holds it: not configured. `fixed` where the port is
    /// hard-wired and the device not removable.
    pub(crate) fn plug(&self, port: &str, kind: Kind, fixed: bool) {
        self.plug_interfaces(port, &[kind], fixed);
    }

    /// A device plugged into `port` as [`Machine::plug`] does, with an
    /// interface of each of `kinds`, numbered in order; its descriptors are
    /// the first's.
    pub(crate) fn plug_interfaces(&self, port: &str, kinds: &[Kind], fixed: bool) {
        let descriptors = kinds.first().map_or("", |kind| kind.descriptors);
        let (connect, removable) = if fixed {
            ("hardwired\n", "fixed\n")
        } else {
            ("hotplug\n", "removable\n")
        };
        self.lay(
            &format!("{CONTROLLER}/{port}"),
            &[
                ("authorized", "0\n"),
                ("descriptors", descriptors),
                ("removable", removable),
                ("port/connect_type", connect),
            ],
        );
        for (number, kind) in kinds.iter().enumerate() {
            let interface = format!("{CONTROLLER}/{port}/{port}:1.{number}");
            self.lay_unlinked(
                &interface,
                &[
                    ("authorized", "0\n"),
                    ("bInterfaceClass", kind.class),
                    ("bInterfaceNumber", &format!("{number:02x}\n")),
                    ("modalias", kind.modalias),
                ],
            );
        }
    }

    /// The device on `port` unplugged.
    pub(crate) fn unplug(&self, port: &str) {
        std::fs::remove_dir_all(self.sys().join("devices").join(CONTROLLER).join(port))
            .expect("unplugged");
        std::fs::remove_file(self.sys().join("bus/usb/devices").join(port)).expect("its link");
    }

    /// The switch of the device or interface `name` on `port`, as written.
    pub(crate) fn switch(&self, port: &str, name: &str) -> String {
        let path = if name == port {
            self.sys()
                .join("devices")
                .join(CONTROLLER)
                .join(port)
                .join("authorized")
        } else {
            self.sys()
                .join("devices")
                .join(CONTROLLER)
                .join(port)
                .join(name)
                .join("authorized")
        };
        std::fs::read_to_string(path)
            .expect("a switch")
            .trim_ascii_end()
            .to_owned()
    }

    /// A device's or interface's directory laid at `path` below `devices/`,
    /// linked from the bus.
    fn lay(&self, path: &str, facts: &[(&str, &str)]) {
        self.lay_unlinked(path, facts);
        let name = path.rsplit('/').next().unwrap_or(path);
        let bus = self.sys().join("bus/usb/devices");
        std::fs::create_dir_all(&bus).expect("the bus");
        std::os::unix::fs::symlink(format!("../../../devices/{path}"), bus.join(name))
            .expect("its link");
    }

    /// A directory laid at `path` below `devices/`, with `facts`.
    fn lay_unlinked(&self, path: &str, facts: &[(&str, &str)]) {
        let directory = self.sys().join("devices").join(path);
        for (fact, value) in facts {
            let file = directory.join(fact);
            std::fs::create_dir_all(file.parent().unwrap_or(Path::new("/"))).expect("a directory");
            std::fs::write(file, value).expect("a fact");
        }
    }
}

/// A test's announcements: a socket the test writes a byte to.
pub(crate) struct Told(pub(crate) UnixStream);

impl AsFd for Told {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Announcements for Told {
    /// A byte read is a round due; the test's end of the socket closed ends
    /// the run, as a socket the kernel no longer serves would.
    fn drained(&self) -> Result<bool, kernel::Error> {
        let mut byte = [0_u8; 1];
        // Woken by logind alone, nothing waits here: read without waiting.
        self.0.set_nonblocking(true).map_err(|_| closed())?;
        match std::io::Read::read(&mut &self.0, &mut byte) {
            Ok(0) => Err(closed()),
            // `n`: an announcement of a device of another bus.
            Ok(_) => Ok(byte != *b"n"),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
            Err(_) => Err(closed()),
        }
    }
}

/// The test's end of the socket closed, as the run is told it.
pub(crate) fn closed() -> kernel::Error {
    kernel::Error::Read(atomos_syscall_process::Errno::PIPE)
}

/// Reads `heard` into `journal` until an entry of it is `wanted`, or the
/// test's patience is spent: whether one is.
pub(crate) fn heard_until(
    heard: &mpsc::Receiver<Recorded>,
    journal: &mut Vec<Recorded>,
    wanted: impl Fn(&Recorded) -> bool,
) -> bool {
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while !journal.iter().any(&wanted) {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match heard.recv_timeout(left) {
            Ok(entry) => journal.push(entry),
            Err(_) => return false,
        }
    }
    true
}
