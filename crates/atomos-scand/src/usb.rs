// SPDX-License-Identifier: Apache-2.0

//! The scanners on the machine's USB (decision 0305, roadmap M22.95):
//! devices that carry IPP over USB, each spoken to in eSCL over its
//! interfaces -- one HTTP exchange an interface, as one more connector of
//! the one client ([`atomos_http_agent::Client::over`]).
//!
//! - **Found as sysfs lists them** ([`Machine`]): every device attached
//!   now whose active configuration has an interface of IPP over USB, and
//!   whose quirks do not say it is not served -- nothing opened to list
//!   them. Whether such a device scans, the service asks it, once a plug
//!   ([`crate::service`]): a printer carries IPP over USB too.
//! - **Its id** is made of what names the device wherever it is plugged
//!   -- its vendor's and product's ids and its serial number -- or, where
//!   it gives no serial number, of its port: `usb:` and 32 hexadecimal
//!   digits of their framed SHA-256 ([`ID_DOMAIN`]), which says neither.
//! - **Its links** ([`linked`]): each of its interfaces of IPP over USB --
//!   as many as its quirks allow -- claimed and set, each a channel of
//!   whole packets ([`atomos_usb::ippusb::channel`]); at the first call of
//!   a plug, the device reset on its port, or each interface soft-reset,
//!   where its quirks say so, as ipp-usb resets a device it starts to
//!   serve. They are held only as long as calls use them: a service idle
//!   holds no device and no transfer pending (SC-16).
//! - **A device that does not read** is passed over, and why is said
//!   ([`Listed::unread`]).
//! - **Its coming and going is announced** ([`Announcements`]): while the
//!   service runs, it follows udev's announcements of the machine's
//!   devices, and one of a device on USB has the service read sysfs anew
//!   and ask each new plug at once (SC-1). udev's, not the kernel's: udev
//!   announces a device once its rules set who may open its node, so that
//!   the service asks a device it may open. What an announcement says is
//!   not read beyond its subsystem: sysfs says the device whole.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_http_agent::Link;
use atomos_syscall::net::netlink::{self, SocketAddrNetlink};
use atomos_syscall::net::{RecvFlags, Waiting};
use atomos_syscall_process::Errno;
use atomos_usb::attached;
use atomos_usb::device::Opened;
use atomos_usb::ippusb::channel::{Channel, Pipe};
use atomos_usb::ippusb::quirks::{self, Quirks, Reset};
use atomos_usb::ippusb::{self, Interface};

/// Where sysfs is on a machine.
pub const SYSFS: &str = "/sys";

/// Where usbfs's nodes are on a machine.
pub const DEVICES: &str = "/dev/bus/usb";

/// How long each interface's soft reset at a plug's first call is waited
/// for: a control transfer a device answers at once or not at all.
const FIRST_RESET_WITHIN: Duration = Duration::from_secs(1);

/// A device attached that carries IPP over USB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attached {
    /// What the service names it by.
    pub id: String,
    /// What a person calls it: its make and model, as it names itself.
    pub name: String,
    /// Its port, as sysfs names it.
    pub port: String,
    /// The bus it is on.
    pub bus: u16,
    /// Its number on that bus, which a new plug changes.
    pub number: u16,
    /// Its interfaces of IPP over USB.
    pub interfaces: Vec<Interface>,
    /// What it needs.
    pub quirks: Quirks,
}

impl Attached {
    /// What tells one plug of it from another: its port, its bus and its
    /// number.
    #[must_use]
    pub fn plug(&self) -> (String, u16, u16) {
        (self.port.clone(), self.bus, self.number)
    }
}

/// What a listing of the machine's USB found.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listed {
    /// The devices attached now that carry IPP over USB and are served.
    pub scanners: Vec<Attached>,
    /// Why each device that did not read was passed over.
    pub unread: Vec<String>,
}

/// How the service reaches the machine's USB: sysfs and usbfs on a
/// machine, a simulated device in a test.
pub trait Attachment: Send + Sync {
    /// The devices attached now.
    fn attached(&self) -> Listed;

    /// `device`'s links, made ready by [`linked`] -- at its plug's `first`
    /// call, reset as its quirks say.
    ///
    /// # Errors
    ///
    /// The error number usbfs answered: `ENOENT` or `ENODEV` where the
    /// device went, `EBUSY` where another descriptor holds an interface,
    /// `EACCES` where the service may not open it.
    fn links(&self, device: &Attached, first: bool) -> Result<Vec<Box<dyn Link>>, Errno>;
}

/// No USB: the service of a test that asks the network alone.
#[derive(Debug, Clone, Copy, Default)]
pub struct Nothing;

impl Attachment for Nothing {
    fn attached(&self) -> Listed {
        Listed::default()
    }

    fn links(&self, _: &Attached, _: bool) -> Result<Vec<Box<dyn Link>>, Errno> {
        Err(Errno::NODEV)
    }
}

/// The machine's USB: sysfs under `sysfs`, usbfs's nodes under `devices`.
#[derive(Debug, Clone)]
pub struct Machine {
    sysfs: PathBuf,
    devices: PathBuf,
}

impl Machine {
    /// The machine's own: [`SYSFS`] and [`DEVICES`].
    #[must_use]
    pub fn own() -> Self {
        Self::at(Path::new(SYSFS), Path::new(DEVICES))
    }

    /// The USB of a sysfs at `sysfs` and nodes under `devices`.
    #[must_use]
    pub fn at(sysfs: &Path, devices: &Path) -> Self {
        Self {
            sysfs: sysfs.to_owned(),
            devices: devices.to_owned(),
        }
    }
}

impl Attachment for Machine {
    fn attached(&self) -> Listed {
        let (listed, unread) = attached::listed(&self.sysfs);
        Listed {
            scanners: scanners(&listed),
            unread: unread.iter().map(ToString::to_string).collect(),
        }
    }

    fn links(&self, device: &Attached, first: bool) -> Result<Vec<Box<dyn Link>>, Errno> {
        let opened = Opened::open(&attached::node(&self.devices, device.bus, device.number))?;
        linked(
            device,
            first,
            || opened.reset(),
            |interface| opened.claim(interface),
        )
    }
}

/// The kind of name a scanner's id on USB is, the domain of its framed
/// digest (`atomos_cryptography::digest::framed`): of its vendor's and
/// product's ids, big-endian as USB's descriptors say them, then `serial`
/// and its serial number, or `port` and its port where it gives none.
pub const ID_DOMAIN: &str = "atomos scanner identifier";

/// The devices of `listed` that carry IPP over USB in their active
/// configuration and are served, as the service names them.
#[must_use]
pub fn scanners(listed: &[attached::Attached]) -> Vec<Attached> {
    listed
        .iter()
        .filter_map(|device| {
            let configuration = device.device.configuration(device.configuration?)?;
            let interfaces = ippusb::interfaces(configuration);
            let manufacturer = device.manufacturer.as_deref().unwrap_or_default();
            let product = device.product.as_deref().unwrap_or_default();
            let quirks = quirks::of(
                device.device.vendor,
                device.device.product,
                manufacturer,
                product,
            );
            if interfaces.is_empty() || !quirks.served {
                return None;
            }
            let (by, value) = device
                .serial
                .as_deref()
                .map_or(("port", device.port.as_str()), |serial| ("serial", serial));
            let digest = atomos_cryptography::digest::framed(
                ID_DOMAIN,
                &[
                    &device.device.vendor.to_be_bytes(),
                    &device.device.product.to_be_bytes(),
                    by.as_bytes(),
                    value.as_bytes(),
                ],
            );
            let name = quirks::make_and_model(manufacturer, product, true);
            let name = if name.trim().is_empty() {
                format!(
                    "USB {:04x}:{:04x}",
                    device.device.vendor, device.device.product
                )
            } else {
                name
            };
            Some(Attached {
                id: format!("usb:{}", atomos_hexadecimal::encode(&digest[..16])),
                name: crate::found::printable(&name),
                port: device.port.clone(),
                bus: device.bus,
                number: device.number,
                interfaces,
                quirks,
            })
        })
        .collect()
}

/// `device`'s links: each interface of IPP over USB -- as many as its
/// quirks allow -- claimed by `claim`, a channel of whole packets each; at
/// its plug's `first` call, the device reset by `reset` before, or each
/// interface soft-reset once claimed, where its quirks say so.
///
/// # Errors
///
/// The error number of the reset, a claim or a soft reset.
pub fn linked<P: Pipe + Sync + 'static>(
    device: &Attached,
    first: bool,
    reset: impl FnOnce() -> Result<(), Errno>,
    mut claim: impl FnMut(Interface) -> Result<P, Errno>,
) -> Result<Vec<Box<dyn Link>>, Errno> {
    if first && device.quirks.reset == Reset::Hard {
        reset()?;
    }
    let most = device
        .quirks
        .most_interfaces
        .unwrap_or(device.interfaces.len());
    let mut links: Vec<Box<dyn Link>> = Vec::new();
    for interface in device.interfaces.iter().take(most) {
        let mut pipe = claim(*interface)?;
        if first && device.quirks.reset == Reset::Soft {
            pipe.reset(FIRST_RESET_WITHIN)?;
        }
        links.push(Box::new(UsbLink(Channel::new(pipe, interface.packet))));
    }
    Ok(links)
}

/// udev's multicast group of `NETLINK_KOBJECT_UEVENT`: its announcements
/// of the machine's devices, made once its rules ran (the kernel's own are
/// the first group).
const UDEV_GROUP: u32 = 2;

/// The longest announcement read whole: the kernel's `UEVENT_BUFFER_SIZE`
/// of 2048 bytes and what udev adds to it, far within.
const ANNOUNCEMENT: usize = 8192;

/// Whether an announcement -- its fields each ended by a NUL, udev's
/// header among them -- is of a device on USB, or of one of its
/// interfaces: `SUBSYSTEM=usb`.
#[must_use]
pub fn names_usb(announcement: &[u8]) -> bool {
    announcement
        .split(|byte| *byte == 0)
        .any(|field| field == b"SUBSYSTEM=usb")
}

/// udev's announcements of the machine's devices, on a socket of their
/// own.
#[derive(Debug)]
pub struct Announcements {
    socket: OwnedFd,
}

impl Announcements {
    /// Listening to udev's announcements: a netlink socket of
    /// `NETLINK_KOBJECT_UEVENT` in udev's group, which a process without
    /// privilege may join, and only udev, the kernel's peer, may send to.
    ///
    /// # Errors
    ///
    /// The error number the kernel refused the socket or its group with.
    pub fn open() -> Result<Self, Errno> {
        let socket = netlink::socket(netlink::KOBJECT_UEVENT, Waiting::Blocks)?;
        atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, UDEV_GROUP))?;
        Ok(Self::over(socket))
    }

    /// The announcements that come on `socket`.
    #[must_use]
    pub const fn over(socket: OwnedFd) -> Self {
        Self { socket }
    }

    /// The next announcement waited for: whether it may be of a device on
    /// USB -- one is, or some were lost to a burst that ran the socket's
    /// buffer over (`ENOBUFS`), among which one may have been.
    ///
    /// # Errors
    ///
    /// `ESHUTDOWN` where the socket ended, the error number the kernel
    /// answered otherwise.
    pub fn next(&self) -> Result<bool, Errno> {
        let mut buffer = [0_u8; ANNOUNCEMENT];
        let received = atomos_syscall::io::retry_on_intr(|| {
            atomos_syscall::net::recv(&self.socket, &mut buffer, RecvFlags::empty())
        });
        heard(received.map(|came| &buffer[..came.length]))
    }
}

/// What one read of the announcements, `received`, says: whether it may
/// have been of a device on USB.
///
/// # Errors
///
/// As [`Announcements::next`].
fn heard(received: Result<&[u8], Errno>) -> Result<bool, Errno> {
    match received {
        Ok([]) => Err(Errno::SHUTDOWN),
        Ok(announcement) => Ok(names_usb(announcement)),
        Err(Errno::NOBUFS) => Ok(true),
        Err(errno) => Err(errno),
    }
}

/// An interface's channel, as the one client's link.
struct UsbLink<P>(Channel<P>);

impl<P: Pipe + Sync + 'static> Link for UsbLink<P> {
    fn send(&mut self, bytes: &[u8], deadline: Option<Instant>) -> Result<(), std::io::Error> {
        self.0.send(bytes, deadline)
    }

    fn receive(
        &mut self,
        buffer: &mut [u8],
        deadline: Option<Instant>,
    ) -> Result<usize, std::io::Error> {
        self.0.receive(buffer, deadline)
    }

    fn reset(&mut self, deadline: Option<Instant>) -> Result<(), std::io::Error> {
        self.0.reset(deadline)
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::heard;

    // Requirement: SC-1 -- each read of udev's announcements says whether
    // the machine's USB is to be read again: an announcement of a device on
    // USB, or some lost to a burst (`ENOBUFS`), among which one may have
    // been; nothing read is their end, and any other error is said.
    // Technique: partition of what a read gives. Oracle: specification.
    #[test]
    fn each_read_of_the_announcements_says_whether_usb_is_read_again() {
        assert_eq!(heard(Ok(b"add@/x\0SUBSYSTEM=usb\0")), Ok(true));
        assert_eq!(heard(Ok(b"add@/x\0SUBSYSTEM=block\0")), Ok(false));
        assert_eq!(heard(Err(Errno::NOBUFS)), Ok(true));
        assert_eq!(heard(Ok(b"")), Err(Errno::SHUTDOWN));
        assert_eq!(heard(Err(Errno::BADF)), Err(Errno::BADF));
    }
}
