// SPDX-License-Identifier: Apache-2.0

//! The devices of a machine a configuration may use, and which of them the
//! system that runs has no driver for (M8.46; D-20261224-0220; the study
//! hardwarefitness, sections 3.3 and 4.2).
//!
//! Every image contains Setup, which runs the image it installs, on its own
//! kernel, modules and firmware (Q-370 as amended): whether an image drives
//! a device is answered by looking, never predicted. A device is known to
//! have **no driver** only where all of these hold:
//!
//! - no driver is bound to it: its `driver` link is not there;
//! - no module of the running kernel's matches its `modalias` -- neither
//!   one of `modules.alias` nor one built in (its `alias` entries in
//!   `modules.builtin.modinfo`, or `modules.builtin.alias` where a kernel
//!   has that text; Debian's have none), read by the one reader of the
//!   image's driver tables ([`crate::drivers`]).
//!   The modules every image blocks are not in the image at all, so they
//!   match nothing either. A module that matches and did not bind is no
//!   driverless device: the probe has its reason, which is the kernel's,
//!   and a guess from the log is no fact;
//! - a PCI function is not powered off: not in `D3cold` (a hybrid laptop's
//!   second graphics processor), and not answering `0xff` for its revision,
//!   as a function that is gone answers every read of its configuration;
//! - a USB interface is not held by decision 0310: `authorized` is not 0.
//!
//! The devices are read once the kernel's announcements of them are
//! handled: while udev's queue is not empty (`/run/udev/queue` is there, as
//! systemd's `udevadm settle` reads it), a driver may yet bind, a function
//! that works may not show it yet, and nothing is known.
//!
//! Each device is classified by what it says it is -- a PCI function by its
//! class code (PCI Code and ID Assignment Specification 1.15, section 1), a
//! USB interface by its interface class (the USB-IF's class codes) -- into a
//! [`Function`] a configuration may use; any other is no function of this
//! module's, and nothing is said of it. A USB interface of the vendor's own
//! class (`0xff`), as most USB Wi-Fi adapters and fingerprint readers say
//! they are, is classified by nothing here: no table of their identifiers
//! is sourced yet, so such an interface is no function, and missed rather
//! than misnamed. A function works where a device of it has a driver bound,
//! or where the kernel made what a driver of it makes: a wireless phy, a
//! sound card, a video device, a Bluetooth controller. The VGA function of
//! a board management controller is no display of the machine's, bound or
//! not: it draws the controller's remote console, never a person's screen.
//!
//! A device is named as a person finds it: its kind, its maker's and its
//! model's identifiers -- the names of `pci.ids` and `usb.ids` are not read
//! yet, as no reader of them is in the image -- and where it sits.

use std::collections::BTreeSet;
use std::path::Path;

use serde::Serialize;

use crate::drivers::Families;
use crate::fact::{Known, Reading};
use crate::inventory::{Unread, entries, escaped, linked, parsed};
use crate::sysfs;

/// The running kernel's release, under the root.
const RELEASE: &str = "proc/sys/kernel/osrelease";

/// Where the running kernel's modules and their tables lie, under the root,
/// each release in a directory of its own.
const MODULES: &str = "usr/lib/modules";

/// The PCI functions, under the root.
const PCI: &str = "sys/bus/pci/devices";

/// The USB devices and their interfaces, under the root.
const USB: &str = "sys/bus/usb/devices";

/// There while udev's queue of the kernel's announcements is not empty,
/// under the root (systemd's `udev_queue_is_empty`, `src/libudev/libudev-util.c`).
const QUEUE: &str = "run/udev/queue";

/// What the kernel makes of a working device of a function, under the root:
/// a wireless phy, a sound card, a video device, a Bluetooth controller.
const MADE: [(&str, Function); 4] = [
    ("sys/class/ieee80211", Function::Wireless),
    ("sys/class/sound", Function::Sound),
    ("sys/class/video4linux", Function::Camera),
    ("sys/class/bluetooth", Function::Bluetooth),
];

/// What a device does for a machine, as far as a configuration may use it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Function {
    /// A storage controller: the disks behind it.
    Storage,
    /// A wired network controller: its sockets.
    Ethernet,
    /// A wireless network controller.
    Wireless,
    /// A display controller.
    Display,
    /// A sound controller.
    Sound,
    /// A camera.
    Camera,
    /// A Bluetooth controller.
    Bluetooth,
}

impl Function {
    /// Every function, in the order they are said.
    #[cfg(test)]
    pub(crate) const ALL: [Self; 7] = [
        Self::Storage,
        Self::Ethernet,
        Self::Wireless,
        Self::Display,
        Self::Sound,
        Self::Camera,
        Self::Bluetooth,
    ];

    /// What a device of it is, as a person names it.
    #[must_use]
    pub fn kind(self) -> &'static str {
        match self {
            Self::Storage => "storage controller",
            Self::Ethernet => "Ethernet controller",
            Self::Wireless => "Wi-Fi controller",
            Self::Display => "display controller",
            Self::Sound => "sound controller",
            Self::Camera => "camera",
            Self::Bluetooth => "Bluetooth controller",
        }
    }

    /// What does not work where no device of it has a driver.
    #[must_use]
    pub fn costs(self) -> &'static str {
        match self {
            Self::Storage => "the disks behind it are not seen",
            Self::Ethernet => "its network sockets do not come up",
            Self::Wireless => "Wi-Fi does not work",
            Self::Display => {
                "the screen is drawn by the firmware's framebuffer alone, unaccelerated, at the \
                 resolution the firmware set"
            }
            Self::Sound => "no sound is played or recorded",
            Self::Camera => "the camera takes no picture",
            Self::Bluetooth => "no Bluetooth device pairs",
        }
    }

    /// The function a PCI function of the class code `class` -- its base
    /// class, its subclass and its programming interface -- is, where it
    /// is one of these: a mass storage controller of any kind (base class
    /// 01h); an Ethernet controller (02h 00h); another network controller
    /// (02h 80h), which is what every Wi-Fi card of Intel, `MediaTek`,
    /// Qualcomm, Realtek and Broadcom in the study's 53 machines says, and
    /// a wireless controller of IEEE 802.11a or 802.11b (0Dh 20h, 0Dh 21h);
    /// a display controller of any kind (03h); a multimedia audio device or
    /// an audio device of HD Audio (04h 01h, 04h 03h); a Bluetooth
    /// controller (0Dh 11h). PCI Code and ID Assignment Specification 1.15,
    /// section 1. A multimedia video device (04h 00h) is none: a TV tuner
    /// and a capture card say it as a camera would, and a camera of a
    /// laptop is on USB.
    #[must_use]
    pub fn of_pci_class(class: u32) -> Option<Self> {
        let [_, base, sub, _] = class.to_be_bytes();
        match (base, sub) {
            (0x01, _) => Some(Self::Storage),
            (0x02, 0x00) => Some(Self::Ethernet),
            (0x02, 0x80) | (0x0d, 0x20 | 0x21) => Some(Self::Wireless),
            (0x03, _) => Some(Self::Display),
            (0x04, 0x01 | 0x03) => Some(Self::Sound),
            (0x0d, 0x11) => Some(Self::Bluetooth),
            _ => None,
        }
    }

    /// The function a USB interface of the class, subclass and protocol
    /// `class` is, where it is one of these: an audio control interface
    /// (01h 01h), one a sound device has; a video control interface (0Eh
    /// 01h), one a camera has; a Bluetooth programming interface (E0h 01h
    /// 01h). The USB-IF's Defined Class Codes; Universal Serial Bus Device
    /// Class Definition for Audio Devices 1.0, A.1 and A.2; for Video
    /// Devices 1.5, A.1 and A.2. A storage or network interface on USB is
    /// none: what anybody plugs in carries no disk or socket of the
    /// machine's own ([`crate::transport`]).
    #[must_use]
    pub fn of_usb_class(class: [u8; 3]) -> Option<Self> {
        match class {
            [0x01, 0x01, _] => Some(Self::Sound),
            [0x0e, 0x01, _] => Some(Self::Camera),
            [0xe0, 0x01, 0x01] => Some(Self::Bluetooth),
            _ => None,
        }
    }
}

/// The bus a device is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Bus {
    /// PCI, PCI Express: a function, by its address.
    Pci,
    /// USB: a device, by its port path.
    Usb,
}

/// Whether a device of `function` and the identifiers `[vendor, product]` is the VGA function of a board management controller:
/// any of ASPEED's (`ast`'s table, `drivers/gpu/drm/ast/ast_drv.c`, v6.12),
/// and Matrox's G200 of servers -- SE A and B, EV, WB, EH, ER, EW3, EH3,
/// `mgag200_pci_table` in `drivers/gpu/drm/mgag200/mgag200_drv.c`, v6.12.
/// It draws the remote console of the controller, never a person's screen.
pub(crate) fn board_management(function: Function, [vendor, product]: [u16; 2]) -> bool {
    const ASPEED: u16 = 0x1a03;
    const MATROX: u16 = 0x102b;
    function == Function::Display
        && (vendor == ASPEED
            || (vendor == MATROX
                && matches!(
                    product,
                    0x0522 | 0x0524 | 0x0530 | 0x0532 | 0x0533 | 0x0534 | 0x0536 | 0x0538
                )))
}

/// A device of a [`Function`] that no driver of the running system binds
/// and no module of it matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Device {
    /// What it does.
    pub function: Function,
    /// The bus it is on.
    pub bus: Bus,
    /// Where it sits: a PCI function's address, `0000:03:00.0`, a USB
    /// device's port path, `1-2`, as the kernel names it -- one device
    /// once, whichever of its interfaces say its function (a Bluetooth
    /// adapter's HCI and SCO interfaces both do).
    pub slot: String,
    /// Its maker's identifier, written as `lspci` and `lsusb` write it,
    /// four hexadecimal digits.
    #[serde(serialize_with = "hexadecimal")]
    pub vendor: u16,
    /// Its model's identifier, written so.
    #[serde(serialize_with = "hexadecimal")]
    pub product: u16,
}

/// `identifier` as four lowercase hexadecimal digits, as `lspci -n` and the
/// parts' record write one.
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's `serialize_with` hands the field by reference"
)]
fn hexadecimal<S: serde::Serializer>(identifier: &u16, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&format!("{identifier:04x}"))
}

/// As a person finds it: `the Wi-Fi controller 14c3:0616 at PCI
/// 0000:02:00.0`.
impl std::fmt::Display for Device {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let bus = match self.bus {
            Bus::Pci => "PCI",
            Bus::Usb => "USB",
        };
        write!(
            formatter,
            "the {} {:04x}:{:04x} at {bus} {}",
            self.function.kind(),
            self.vendor,
            self.product,
            self.slot
        )
    }
}

/// What the running system's drivers make of a machine's devices.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Devices {
    /// Each function some device of the machine's has a driver for.
    pub working: BTreeSet<Function>,
    /// Each device of a function that no driver binds and no module of the
    /// running kernel's matches, in the order the kernel lists them.
    pub driverless: Vec<Device>,
}

impl Devices {
    /// Those of `function` among [`Devices::driverless`].
    pub fn without_a_driver(&self, function: Function) -> impl Iterator<Item = &Device> {
        self.driverless
            .iter()
            .filter(move |device| device.function == function)
    }
}

/// What the drivers of the system that runs on the machine whose root is
/// `root` make of its devices: known where the running kernel's release
/// and its driver tables are there and everything read reads; not reported
/// where udev has not handled the kernel's announcements yet, the kernel
/// says no release, or its tables are not in the image -- nothing is
/// judged by a table that is not there, which would match nothing; unread,
/// naming the file, where a file is there and does not read.
#[must_use]
pub fn read(root: &Path) -> Reading<Devices> {
    let queue = root.join(QUEUE);
    if queue.exists() {
        return Reading::NotReported(
            format!(
                "udev has not handled the kernel's announcements of its devices yet ({} is \
                 there), so a driver may yet bind",
                queue.display()
            )
            .into(),
        );
    }
    let release_at = root.join(RELEASE);
    let Ok(release) = std::fs::read_to_string(&release_at) else {
        return Reading::NotReported(
            format!(
                "the running kernel says no release in {}",
                release_at.display()
            )
            .into(),
        );
    };
    let tables = root.join(MODULES).join(release.trim());
    let aliases = tables.join(atomos_kernel_modules::aliases::FILE);
    if !aliases.is_file() {
        return Reading::NotReported(
            format!(
                "the running kernel's driver tables are not in the image: {} is not there",
                aliases.display()
            )
            .into(),
        );
    }
    let families = match Families::read(&tables) {
        Ok(families) => families,
        Err(source) => {
            return Reading::Unread(
                atomos_error::said(&Unread::Tables {
                    path: tables,
                    source,
                })
                .into(),
            );
        }
    };
    match devices(root, &families) {
        Ok(devices) => Reading::Known(Known::read(devices)),
        Err(unread) => Reading::Unread(atomos_error::said(&unread).into()),
    }
}

/// The devices under `root`, judged by `families`.
fn devices(root: &Path, families: &Families) -> Result<Devices, Unread> {
    let mut found = Devices::default();
    pci_functions(root, families, &mut found)?;
    usb_interfaces(root, families, &mut found)?;
    for (class, function) in MADE {
        if !entries(&root.join(class), true)?.is_empty() {
            found.working.insert(function);
        }
    }
    Ok(found)
}

/// The PCI functions under `root`, judged by `families`, into `found`.
fn pci_functions(root: &Path, families: &Families, found: &mut Devices) -> Result<(), Unread> {
    for name in entries(&root.join(PCI), true)? {
        let at = root.join(PCI).join(&name);
        let Some(class) = parsed(&at.join("class"), sysfs::pci_class)? else {
            continue;
        };
        let Some(function) = Function::of_pci_class(class) else {
            continue;
        };
        // A function gone while it was read says nothing more.
        let (Some(vendor), Some(product)) = (
            parsed(&at.join("vendor"), sysfs::pci_word)?,
            parsed(&at.join("device"), sysfs::pci_word)?,
        ) else {
            continue;
        };
        if board_management(function, [vendor, product]) {
            continue;
        }
        if linked(&at.join("driver"))?.is_some() {
            found.working.insert(function);
            continue;
        }
        let asleep = parsed(&at.join("power_state"), |said| {
            sysfs::line(said).map(str::to_owned)
        })?
        .is_some_and(|state| state == "D3cold")
            || parsed(&at.join("revision"), sysfs::pci_byte)? == Some(0xff);
        let Some(modalias) = modalias(&at)? else {
            continue;
        };
        if asleep || families.matched(&modalias).any() {
            continue;
        }
        found.driverless.push(Device {
            function,
            bus: Bus::Pci,
            slot: escaped(&name),
            vendor,
            product,
        });
    }
    Ok(())
}

/// The USB interfaces under `root`, judged by `families`, into `found`:
/// a device once for each function its interfaces say.
fn usb_interfaces(root: &Path, families: &Families, found: &mut Devices) -> Result<(), Unread> {
    for name in entries(&root.join(USB), true)? {
        // An interface's name has a colon; a device's and a root hub's
        // have none.
        if !name.as_encoded_bytes().contains(&b':') {
            continue;
        }
        let at = root.join(USB).join(&name);
        let byte = |file: &str| parsed(&at.join(file), sysfs::byte);
        let (Some(class), Some(subclass), Some(protocol)) = (
            byte("bInterfaceClass")?,
            byte("bInterfaceSubClass")?,
            byte("bInterfaceProtocol")?,
        ) else {
            continue;
        };
        let Some(function) = Function::of_usb_class([class, subclass, protocol]) else {
            continue;
        };
        if linked(&at.join("driver"))?.is_some() {
            found.working.insert(function);
            continue;
        }
        let held = parsed(&at.join("authorized"), sysfs::switch)? == Some(false);
        let Some(modalias) = modalias(&at)? else {
            continue;
        };
        if held || families.matched(&modalias).any() {
            continue;
        }
        // The interface's device is the directory above it, named before
        // the colon; one already found for this function is said once; one
        // gone while it was read says nothing more.
        let slot = escaped(&name);
        let slot = slot
            .split_once(':')
            .map_or(slot.as_str(), |(device, _)| device)
            .to_owned();
        if found
            .driverless
            .iter()
            .any(|known| known.bus == Bus::Usb && known.function == function && known.slot == slot)
        {
            continue;
        }
        let device = at.join("..");
        let (Some(vendor), Some(product)) = (
            parsed(&device.join("idVendor"), sysfs::usb_word)?,
            parsed(&device.join("idProduct"), sysfs::usb_word)?,
        ) else {
            continue;
        };
        found.driverless.push(Device {
            function,
            bus: Bus::Usb,
            slot,
            vendor,
            product,
        });
    }
    Ok(())
}

/// The `modalias` of the device at `at`, by which the kernel and `kmod`
/// match its drivers; none where the device is gone.
fn modalias(at: &Path) -> Result<Option<String>, Unread> {
    parsed(&at.join("modalias"), |said| {
        sysfs::line(said).map(str::to_owned)
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use super::{Bus, Device, Devices, Function};
    use crate::fact::Reading;

    /// The running kernel's release in every test machine.
    const RELEASE: &str = "6.12.63+deb13-amd64";

    /// Lines of `modules.alias` for the drivers of the test machines, of
    /// the form Debian 6.12's have: the laptop's Wi-Fi, Ethernet of Intel and
    /// Realtek, `NVMe` by its class, HD Audio by its class, and Intel's
    /// graphics.
    pub(crate) const ALIASES: &str = "\
alias pci:v00008086d000051F1sv*sd*bc*sc*i* iwlwifi
alias pci:v00008086d000015F3sv*sd*bc*sc*i* igc
alias pci:v000010ECd00008168sv*sd*bc*sc*i* r8169
alias pci:v*d*sv*sd*bc01sc08i02* nvme
alias pci:v*d*sv*sd*bc04sc03i00* snd_hda_intel
alias pci:v00008086d0000A7A1sv*sd*bc03sc*i* i915
";

    /// Writes `contents` at `path` under `root`, its directories made.
    pub(crate) fn put(root: &Path, path: &str, contents: &str) {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("directories");
        std::fs::write(at, contents).expect("written");
    }

    /// The running kernel's release and its driver tables under `root`,
    /// `modules.alias` saying `aliases`.
    pub(crate) fn kernel(root: &Path, aliases: &str) {
        put(root, "proc/sys/kernel/osrelease", &format!("{RELEASE}\n"));
        let tables = format!("usr/lib/modules/{RELEASE}");
        put(root, &format!("{tables}/modules.alias"), aliases);
        put(root, &format!("{tables}/modules.builtin.modinfo"), "");
        put(root, &format!("{tables}/modules.dep"), "");
        put(root, &format!("{tables}/modules.builtin"), "");
    }

    /// A PCI function at `slot` of the class code `class` and the
    /// identifiers `ids`, as the kernel lays it out -- its `modalias` as
    /// `drivers/pci/pci-sysfs.c` writes it -- bound to `driver` where one is
    /// named.
    pub(crate) fn pci(root: &Path, slot: &str, class: u32, ids: [u16; 2], driver: Option<&str>) {
        let at = format!("sys/bus/pci/devices/{slot}");
        let [_, base, sub, interface] = class.to_be_bytes();
        put(root, &format!("{at}/class"), &format!("{class:#08x}\n"));
        put(root, &format!("{at}/vendor"), &format!("{:#06x}\n", ids[0]));
        put(root, &format!("{at}/device"), &format!("{:#06x}\n", ids[1]));
        put(root, &format!("{at}/revision"), "0x01\n");
        put(root, &format!("{at}/power_state"), "D0\n");
        put(
            root,
            &format!("{at}/modalias"),
            &format!(
                "pci:v{:08X}d{:08X}sv{:08X}sd{:08X}bc{base:02X}sc{sub:02X}i{interface:02X}\n",
                ids[0], ids[1], ids[0], 0x0001
            ),
        );
        if let Some(driver) = driver {
            let target = root.join(format!("sys/bus/pci/drivers/{driver}"));
            std::fs::create_dir_all(&target).expect("the driver");
            std::os::unix::fs::symlink(target, root.join(at).join("driver")).expect("linked");
        }
    }

    /// A USB interface `name` of `class` -- class, subclass, protocol -- on
    /// a device of the identifiers `ids`, as the kernel lays it out: the
    /// interface beneath its device, and linked from the bus's list; bound
    /// to `driver` where one is named; admitted by decision 0310 as
    /// `admitted` says (its `authorized` file).
    pub(crate) fn usb(
        root: &Path,
        name: &str,
        (class, ids): ([u8; 3], [u16; 2]),
        driver: Option<&str>,
        admitted: bool,
    ) {
        let (device, _) = name.split_once(':').expect("an interface's name");
        let real = format!("sys/devices/pci0000:00/0000:00:14.0/usb1/{device}");
        put(
            root,
            &format!("{real}/idVendor"),
            &format!("{:04x}\n", ids[0]),
        );
        put(
            root,
            &format!("{real}/idProduct"),
            &format!("{:04x}\n", ids[1]),
        );
        let at = format!("{real}/{name}");
        for (file, byte) in [
            ("bInterfaceClass", class[0]),
            ("bInterfaceSubClass", class[1]),
            ("bInterfaceProtocol", class[2]),
        ] {
            put(root, &format!("{at}/{file}"), &format!("{byte:02x}\n"));
        }
        put(
            root,
            &format!("{at}/authorized"),
            if admitted { "1\n" } else { "0\n" },
        );
        put(
            root,
            &format!("{at}/modalias"),
            &format!(
                "usb:v{:04X}p{:04X}d0100dc00dsc00dp00ic{:02X}isc{:02X}ip{:02X}in00\n",
                ids[0], ids[1], class[0], class[1], class[2]
            ),
        );
        if let Some(driver) = driver {
            let target = root.join(format!("sys/bus/usb/drivers/{driver}"));
            std::fs::create_dir_all(&target).expect("the driver");
            std::os::unix::fs::symlink(target, root.join(&at).join("driver")).expect("linked");
        }
        std::fs::create_dir_all(root.join("sys/bus/usb/devices")).expect("the bus");
        std::os::unix::fs::symlink(root.join(&at), root.join("sys/bus/usb/devices").join(name))
            .expect("linked");
    }

    /// A device of `function` without a driver, as the reader lists one.
    pub(crate) fn driverless(function: Function, bus: Bus, slot: &str, ids: [u16; 2]) -> Device {
        Device {
            function,
            bus,
            slot: slot.to_owned(),
            vendor: ids[0],
            product: ids[1],
        }
    }

    /// Requirement: M8.46 (the study hardwarefitness §4.2: functions
    /// classified by PCI class, and USB by its interface class). Technique:
    /// equivalence partitioning over every base class a machine shows, at
    /// each boundary of the classes a configuration uses. Oracle: the PCI
    /// Code and ID Assignment Specification 1.15, section 1, and the
    /// USB-IF's Defined Class Codes.
    #[test]
    fn each_device_is_classified_by_the_class_it_says() {
        for (class, function) in [
            (0x01_0802, Some(Function::Storage)), // NVMe
            (0x01_0601, Some(Function::Storage)), // AHCI
            (0x01_0400, Some(Function::Storage)), // a RAID controller
            (0x02_0000, Some(Function::Ethernet)),
            (0x02_8000, Some(Function::Wireless)),
            (0x0d_2000, Some(Function::Wireless)),
            (0x0d_2100, Some(Function::Wireless)),
            (0x02_0700, None), // InfiniBand
            (0x03_0000, Some(Function::Display)),
            (0x03_8000, Some(Function::Display)),
            (0x04_0100, Some(Function::Sound)),
            (0x04_0300, Some(Function::Sound)),
            (0x04_0000, None), // a TV tuner's or a capture card's as much as a camera's
            (0x04_8000, None), // another multimedia device
            (0x0d_1100, Some(Function::Bluetooth)),
            (0x0d_8000, None), // another wireless controller
            (0x06_0000, None), // a host bridge
            (0x06_0100, None), // an ISA bridge
            (0x0c_0500, None), // SMBus
            (0x0c_0330, None), // USB's xHCI
            (0x11_8000, None), // signal processing
            (0x10_8000, None), // encryption
            (0x08_8000, None), // a system peripheral
            (0x13_0000, None), // non-essential instrumentation
            (0xff_0000, None), // unassigned
        ] {
            assert_eq!(Function::of_pci_class(class), function, "{class:#08x}");
        }
        for (class, function) in [
            ([0x01, 0x01, 0x00], Some(Function::Sound)),
            ([0x01, 0x02, 0x00], None), // its streaming interface
            ([0x0e, 0x01, 0x00], Some(Function::Camera)),
            ([0x0e, 0x02, 0x00], None),
            ([0xe0, 0x01, 0x01], Some(Function::Bluetooth)),
            ([0xe0, 0x01, 0x03], None), // RNDIS
            ([0xff, 0xff, 0xff], None), // the vendor's: most Wi-Fi sticks, fingerprint readers
            ([0x0b, 0x00, 0x00], None), // a smart card's reader, CCID
            ([0x03, 0x01, 0x01], None), // a keyboard
            ([0x08, 0x06, 0x50], None), // a stick: no disk of the machine's own
            ([0x02, 0x06, 0x00], None), // a dock's Ethernet: no socket of its own
        ] {
            assert_eq!(Function::of_usb_class(class), function, "{class:02x?}");
        }
        assert_eq!(
            atomos_json::to_value(Function::ALL).expect("written"),
            atomos_json::json!([
                "storage",
                "ethernet",
                "wireless",
                "display",
                "sound",
                "camera",
                "bluetooth"
            ])
        );
        for function in Function::ALL {
            assert!(!function.kind().is_empty() && !function.costs().is_empty());
        }
    }

    /// A laptop of the test laptop's kind -- Intel's Wi-Fi, graphics and
    /// HD Audio bound, an `NVMe` disk -- with beside them what a machine
    /// shows unbound: a host bridge, an `SMBus` controller, a second display
    /// function (03h 80h) beside the bound one that no module matches, a
    /// powered-off second graphics processor, a function gone (`0xff`), a
    /// fingerprint
    /// reader of the vendor's class, a Bluetooth controller held by
    /// decision 0310, a network card whose module matches and did not
    /// bind; and two devices no module matches: `MediaTek`'s Wi-Fi card and
    /// a camera on USB.
    pub(crate) fn laptop(root: &Path) {
        kernel(root, ALIASES);
        pci(root, "0000:00:00.0", 0x06_0000, [0x8086, 0xa7a1], None);
        pci(
            root,
            "0000:00:02.0",
            0x03_0000,
            [0x8086, 0xa7a1],
            Some("i915"),
        );
        pci(root, "0000:00:02.1", 0x03_8000, [0x8086, 0xa7a9], None);
        pci(
            root,
            "0000:00:14.3",
            0x02_8000,
            [0x8086, 0x51f1],
            Some("iwlwifi"),
        );
        pci(
            root,
            "0000:00:1f.3",
            0x04_0100,
            [0x8086, 0x51ca],
            Some("snd_hda_intel"),
        );
        pci(root, "0000:00:1f.4", 0x0c_0500, [0x8086, 0x51a3], None);
        pci(root, "0000:01:00.0", 0x03_0200, [0x10de, 0x25a2], None);
        put(
            root,
            "sys/bus/pci/devices/0000:01:00.0/power_state",
            "D3cold\n",
        );
        pci(
            root,
            "0000:02:00.0",
            0x01_0802,
            [0x144d, 0xa80a],
            Some("nvme"),
        );
        pci(root, "0000:03:00.0", 0x02_8000, [0x14c3, 0x0616], None);
        pci(root, "0000:04:00.0", 0x02_0000, [0x10ec, 0x8168], None);
        pci(root, "0000:05:00.0", 0x01_0601, [0x1b4b, 0x9215], None);
        put(root, "sys/bus/pci/devices/0000:05:00.0/revision", "0xff\n");
        usb(
            root,
            "3-1:1.0",
            ([0xff, 0x10, 0xff], [0x06cb, 0x00f9]),
            None,
            true,
        );
        usb(
            root,
            "3-2:1.0",
            ([0xe0, 0x01, 0x01], [0x8087, 0x0033]),
            None,
            false,
        );
        usb(
            root,
            "3-3:1.0",
            ([0x0e, 0x01, 0x00], [0x0c45, 0x6366]),
            None,
            true,
        );
        usb(
            root,
            "3-3:1.1",
            ([0x0e, 0x02, 0x00], [0x0c45, 0x6366]),
            None,
            true,
        );
        std::fs::create_dir_all(root.join("sys/class/ieee80211/phy0")).expect("the phy");
        std::fs::create_dir_all(root.join("sys/class/sound/card0")).expect("the card");
        // The three lines iwlwifi logs for a debug-only file on a card that
        // works (the test laptop, 2026-12-23): no reader reads a log.
        put(
            root,
            "var/log/kern.log",
            &"iwlwifi 0000:00:14.3: firmware: failed to load iwl-debug-yoyo.bin (-2)\n".repeat(3),
        );
    }

    /// Requirement: M8.46 and the study hardwarefitness §3.3 -- a device
    /// is without a driver only where none is bound, no module of the
    /// running kernel's matches it, it is powered and, on USB, not held by
    /// decision 0310; a function works where a device of it is bound or the
    /// kernel made its phy or card. Technique: equivalence partitioning
    /// over each of the conditions, one device each, on one fixture.
    /// Oracle: the sysfs-bus-pci and sysfs-bus-usb ABIs, Debian 6.12's
    /// `modules.alias`, and the study's 53 machines (unbound bridges,
    /// `SMBus` and powered-off graphics everywhere).
    #[test]
    fn a_machine_s_devices_are_judged_by_the_running_kernel_s_tables() {
        let root = tempfile::tempdir().expect("a directory");
        laptop(root.path());
        let read = super::read(root.path());
        assert_eq!(
            read.known(),
            Some(&Devices {
                working: [
                    Function::Storage,
                    Function::Wireless,
                    Function::Display,
                    Function::Sound
                ]
                .into(),
                driverless: vec![
                    driverless(
                        Function::Display,
                        Bus::Pci,
                        "0000:00:02.1",
                        [0x8086, 0xa7a9]
                    ),
                    driverless(
                        Function::Wireless,
                        Bus::Pci,
                        "0000:03:00.0",
                        [0x14c3, 0x0616]
                    ),
                    driverless(Function::Camera, Bus::Usb, "3-3", [0x0c45, 0x6366]),
                ],
            }),
            "{read:?}"
        );
        let devices = read.known().expect("known");
        assert_eq!(
            devices
                .without_a_driver(Function::Camera)
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["the camera 0c45:6366 at USB 3-3"]
        );
        assert_eq!(
            devices.driverless[1].to_string(),
            "the Wi-Fi controller 14c3:0616 at PCI 0000:03:00.0"
        );
        // The breaker: the same machine with a table that names MediaTek's
        // card -- a module matches, and it is no driverless device.
        let named = tempfile::tempdir().expect("a directory");
        laptop(named.path());
        kernel(
            named.path(),
            &format!("{ALIASES}alias pci:v000014C3d00000616sv*sd*bc*sc*i* mt7921e\n"),
        );
        let read = super::read(named.path());
        assert_eq!(
            read.known().map(|devices| devices.driverless.len()),
            Some(2),
            "{read:?}"
        );
        // One Bluetooth adapter without a driver, two interfaces of the
        // class -- its HCI and its SCO -- is one device, said once.
        let adapter = tempfile::tempdir().expect("a directory");
        kernel(adapter.path(), ALIASES);
        for interface in ["1-4:1.0", "1-4:1.1"] {
            usb(
                adapter.path(),
                interface,
                ([0xe0, 0x01, 0x01], [0x8087, 0x0033]),
                None,
                true,
            );
        }
        assert_eq!(
            super::read(adapter.path()).known(),
            Some(&Devices {
                working: BTreeSet::new(),
                driverless: vec![driverless(
                    Function::Bluetooth,
                    Bus::Usb,
                    "1-4",
                    [0x8087, 0x0033]
                )],
            })
        );
        // A Bluetooth controller bound, or the kernel's controller made:
        // Bluetooth works; and a camera made by another driver.
        let made = tempfile::tempdir().expect("a directory");
        kernel(made.path(), ALIASES);
        std::fs::create_dir_all(made.path().join("sys/class/bluetooth/hci0")).expect("made");
        std::fs::create_dir_all(made.path().join("sys/class/video4linux/video0")).expect("made");
        usb(
            made.path(),
            "1-4:1.0",
            ([0xe0, 0x01, 0x01], [0x8087, 0x0026]),
            Some("btusb"),
            true,
        );
        assert_eq!(
            super::read(made.path()).known(),
            Some(&Devices {
                working: [Function::Camera, Function::Bluetooth].into(),
                driverless: Vec::new(),
            })
        );
    }

    /// Requirement: M8.46 and the study hardwarefitness §4.2 -- the VGA
    /// function of a board management controller is no display of the
    /// machine's, bound or not: a server's ASPEED bound by `ast` does not
    /// make its screen work, so a graphics card beside it without a driver
    /// is one; an unbound Matrox `G200eW3` is nothing. Technique: decision
    /// table over the controller and its binding. Oracle: `ast`'s and
    /// `mgag200`'s tables of v6.12 (`drivers/gpu/drm/ast/ast_drv.c`,
    /// `drivers/gpu/drm/mgag200/mgag200_drv.c`).
    #[test]
    fn a_board_management_controller_s_vga_is_no_display_of_the_machine_s() {
        let root = tempfile::tempdir().expect("a directory");
        kernel(
            root.path(),
            &format!("{ALIASES}alias pci:v00001A03d00002000sv*sd*bc03sc*i* ast\n"),
        );
        pci(
            root.path(),
            "0000:02:00.0",
            0x03_0000,
            [0x1a03, 0x2000],
            Some("ast"),
        );
        pci(
            root.path(),
            "0000:05:00.0",
            0x03_0000,
            [0x102b, 0x0536],
            None,
        );
        pci(
            root.path(),
            "0000:41:00.0",
            0x03_0000,
            [0x10de, 0x2bb1],
            None,
        );
        assert_eq!(
            super::read(root.path()).known(),
            Some(&Devices {
                working: BTreeSet::new(),
                driverless: vec![driverless(
                    Function::Display,
                    Bus::Pci,
                    "0000:41:00.0",
                    [0x10de, 0x2bb1]
                )],
            })
        );
        assert!(super::board_management(Function::Display, [0x1a03, 0x2000]));
        assert!(super::board_management(Function::Display, [0x102b, 0x0522]));
        assert!(!super::board_management(
            Function::Display,
            [0x102b, 0x0521]
        ));
        assert!(!super::board_management(Function::Sound, [0x1a03, 0x2000]));
        assert_eq!(
            atomos_json::to_value(driverless(
                Function::Display,
                Bus::Pci,
                "0000:41:00.0",
                [0x10de, 0x0a]
            ))
            .expect("written"),
            atomos_json::json!({
                "function": "display",
                "bus": "pci",
                "slot": "0000:41:00.0",
                "vendor": "10de",
                "product": "000a"
            })
        );
    }

    /// Requirement: D-20261224-0220 (no finding on less than a known fact)
    /// -- without the running kernel's release or its tables, nothing is
    /// judged, and a table or a file not of its form is unread, naming it.
    /// Technique: error guessing at each file the reader needs. Oracle:
    /// the four states of [`crate::fact`].
    #[test]
    fn without_the_kernel_s_tables_nothing_is_known_and_a_broken_file_is_named() {
        let root = tempfile::tempdir().expect("a directory");
        let Reading::NotReported(why) = super::read(root.path()) else {
            panic!("no release");
        };
        assert!(why.contains("says no release"), "{why}");
        put(
            root.path(),
            "proc/sys/kernel/osrelease",
            &format!("{RELEASE}\n"),
        );
        let Reading::NotReported(why) = super::read(root.path()) else {
            panic!("no tables");
        };
        assert!(why.contains("driver tables are not in the image"), "{why}");
        kernel(root.path(), "usbhid\n");
        let Reading::Unread(why) = super::read(root.path()) else {
            panic!("a table not of its form");
        };
        assert!(
            why.starts_with("the driver tables in ") && why.contains("could not be read: "),
            "{why}"
        );
        kernel(root.path(), ALIASES);
        pci(
            root.path(),
            "0000:00:02.0",
            0x03_0000,
            [0x8086, 0xa7a1],
            None,
        );
        put(
            root.path(),
            "sys/bus/pci/devices/0000:00:02.0/class",
            "VGA\n",
        );
        let Reading::Unread(why) = super::read(root.path()) else {
            panic!("a class not of its form");
        };
        assert!(
            why.contains("0000:00:02.0/class says \"VGA\\n\", which is not what the kernel writes"),
            "{why}"
        );
        // A function without a class is passed over, and so is one whose
        // model is not said: it is gone while it is read.
        std::fs::remove_file(root.path().join("sys/bus/pci/devices/0000:00:02.0/class"))
            .expect("removed");
        assert_eq!(super::read(root.path()).known(), Some(&Devices::default()));
        pci(
            root.path(),
            "0000:00:03.0",
            0x03_0000,
            [0x1234, 0x1111],
            None,
        );
        std::fs::remove_file(root.path().join("sys/bus/pci/devices/0000:00:03.0/device"))
            .expect("removed");
        assert_eq!(super::read(root.path()).known(), Some(&Devices::default()));
        // A modalias not of its form.
        put(
            root.path(),
            "sys/bus/pci/devices/0000:00:03.0/device",
            "0x1111\n",
        );
        put(
            root.path(),
            "sys/bus/pci/devices/0000:00:03.0/modalias",
            "\n",
        );
        let Reading::Unread(why) = super::read(root.path()) else {
            panic!("an empty modalias");
        };
        assert!(why.contains("0000:00:03.0/modalias says"), "{why}");
        // A USB interface whose class is not said is passed over.
        let bare = tempfile::tempdir().expect("a directory");
        kernel(bare.path(), ALIASES);
        usb(
            bare.path(),
            "1-1:1.0",
            ([0x01, 0x01, 0x00], [0x046d, 0x0a44]),
            None,
            true,
        );
        std::fs::remove_file(
            bare.path()
                .join("sys/devices/pci0000:00/0000:00:14.0/usb1/1-1/1-1:1.0/bInterfaceProtocol"),
        )
        .expect("removed");
        assert_eq!(super::read(bare.path()).known(), Some(&Devices::default()));
        // While udev's queue is not empty, nothing is known.
        put(bare.path(), "run/udev/queue", "");
        let Reading::NotReported(why) = super::read(bare.path()) else {
            panic!("the queue not handled");
        };
        assert!(why.contains("udev has not handled"), "{why}");
    }

    /// Requirement: D-20261224-0220 (no finding on less than a known fact)
    /// -- whatever is gone while it is read is passed over, never named
    /// and never an error of the whole reading: a PCI function without its
    /// `modalias`, a USB interface without its own, one whose device lost
    /// its identifiers; and a USB device, listed beside its interfaces on
    /// the bus, is no interface. Technique: error guessing at each file a
    /// device that goes away takes with it. Oracle: the sysfs-bus-pci and
    /// sysfs-bus-usb ABIs (a removed device's directory goes as a whole).
    #[test]
    fn whatever_is_gone_while_it_is_read_is_passed_over() {
        let gone = tempfile::tempdir().expect("a directory");
        kernel(gone.path(), ALIASES);
        pci(
            gone.path(),
            "0000:41:00.0",
            0x03_0000,
            [0x10de, 0x2bb1],
            None,
        );
        usb(
            gone.path(),
            "1-1:1.0",
            ([0x0e, 0x01, 0x00], [0x0c45, 0x6366]),
            None,
            true,
        );
        usb(
            gone.path(),
            "1-2:1.0",
            ([0x01, 0x01, 0x00], [0x046d, 0x0a44]),
            None,
            true,
        );
        let real = "sys/devices/pci0000:00/0000:00:14.0/usb1";
        std::os::unix::fs::symlink(
            gone.path().join(real).join("1-2"),
            gone.path().join("sys/bus/usb/devices/1-2"),
        )
        .expect("linked");
        let driverless_now = super::read(gone.path());
        assert_eq!(
            driverless_now
                .known()
                .map(|devices| devices.driverless.len()),
            Some(3),
            "{driverless_now:?}"
        );
        for path in [
            "sys/bus/pci/devices/0000:41:00.0/modalias".to_owned(),
            format!("{real}/1-1/1-1:1.0/modalias"),
            format!("{real}/1-2/idVendor"),
        ] {
            std::fs::remove_file(gone.path().join(path)).expect("removed");
        }
        assert_eq!(super::read(gone.path()).known(), Some(&Devices::default()));
    }
}
