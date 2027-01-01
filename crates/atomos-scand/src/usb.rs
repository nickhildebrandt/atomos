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
//!   devices, heard and read by atomos-syscall's one reader of them
//!   (`atomos_syscall::net::netlink::udev`), and one of a device on USB
//!   ([`USB`]) has the service read sysfs anew and ask each new plug at
//!   once (SC-1). udev's, not the kernel's: udev announces a device once
//!   its rules set who may open its node, so that the service asks a
//!   device it may open. The kernel keeps on the service's socket only
//!   USB's events, and the reader takes only root's, as libudev does. What
//!   an announcement says is not read beyond its subsystem: sysfs says the
//!   device whole.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_http_agent::Link;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::netlink::udev;
use atomos_syscall::net::netlink::uevent::{Matcher, Unheard};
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

/// The subsystem of a device on USB and of its interfaces, which udev's
/// events are kept by on the service's socket.
const SUBSYSTEM: &str = "usb";

/// The announcements that have the service read the machine's USB again:
/// of a device on USB, or of one of its interfaces.
pub const USB: Matcher<'static> = Matcher::Subsystem(&[SUBSYSTEM.as_bytes()]);

/// udev's announcements of the machine's devices on USB, on a socket of
/// their own.
#[derive(Debug)]
pub struct Announcements {
    socket: OwnedFd,
}

impl Announcements {
    /// Listening to udev's announcements of the machine's devices on USB:
    /// a netlink socket of `NETLINK_KOBJECT_UEVENT` in udev's group, which a
    /// process without privilege may join, and only udev, the kernel's
    /// peer, may send to, given udev's filter (`udev::open`).
    ///
    /// # Errors
    ///
    /// The error number the kernel refused the socket or its group with.
    pub fn open() -> Result<Self, Errno> {
        Ok(Self::over(udev::open(SUBSYSTEM)?))
    }

    /// The announcements that come on `socket`, which does not wait.
    #[must_use]
    pub const fn over(socket: OwnedFd) -> Self {
        Self { socket }
    }

    /// The next announcements waited for, every one queued read: whether
    /// one may be of a device on USB -- an event of root's of one
    /// ([`USB`]), or some lost to a burst that ran the socket's buffer over
    /// (`ENOBUFS`), or a message of root's that could not be read, among
    /// which one may have been; another user's message is passed over. A
    /// wait a signal interrupts (`EINTR`) is waited again.
    ///
    /// # Errors
    ///
    /// `ESHUTDOWN` where the socket ended, the error number the kernel
    /// answered otherwise.
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
    )]
    pub fn next(&self) -> Result<bool, Errno> {
        let mut ready = [PollFd::new(&self.socket, PollFlags::IN)];
        atomos_syscall::io::retry_on_intr(|| atomos_syscall::event::poll(&mut ready, None))?;
        let [due] = udev::drain(&self.socket, [&USB]).map_err(|unheard| match unheard {
            Unheard::Ended => Errno::SHUTDOWN,
            Unheard::Failed(errno) => errno,
        })?;
        Ok(due)
    }
}

/// What tells the service its machine's USB may have changed: udev's
/// announcements on a machine ([`Announcements`]), a test's own.
pub trait Following: Send + 'static {
    /// The next announcements waited for: whether one may be of a device
    /// on USB.
    ///
    /// # Errors
    ///
    /// The error number where they ended (`ESHUTDOWN`) or cannot be read.
    fn next(&mut self) -> Result<bool, Errno>;
}

impl Following for Announcements {
    fn next(&mut self) -> Result<bool, Errno> {
        Announcements::next(self)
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
    use std::os::fd::OwnedFd;
    use std::os::unix::net::{UnixDatagram, UnixStream};

    use atomos_syscall::net::netlink::udev::{self, Event};
    use atomos_syscall_process::Errno;

    use super::{Announcements, USB};

    /// udev's event of a device of `subsystem` added.
    fn event(subsystem: &str) -> Vec<u8> {
        let subsystem_field = format!("SUBSYSTEM={subsystem}");
        atomos_testkit::udev::event(
            subsystem,
            &[
                b"ACTION=add",
                b"DEVPATH=/devices/pci0000:00/0000:00:14.0/usb1/1-1",
                subsystem_field.as_bytes(),
                b"SEQNUM=4211",
            ],
        )
    }

    // Requirement: SC-1 -- what has the machine's USB read again: an event
    // of a device on USB or of one of its interfaces, not one of another
    // subsystem, nor one that only begins like USB's. Technique: decision
    // table. Oracle: specification.
    #[test]
    fn an_event_of_a_device_on_usb_has_usb_read_again_and_no_other() {
        let usb = event("usb");
        let usbmisc = event("usbmisc");
        let block = event("block");
        assert!(USB.matches(&Event::read(&usb).expect("an event")));
        assert!(!USB.matches(&Event::read(&usbmisc).expect("an event")));
        assert!(!USB.matches(&Event::read(&block).expect("an event")));
    }

    // Requirement: SC-1 -- the socket the service waits on: another user's
    // message is passed over and the wait says no device on USB; an ended
    // socket is said as `ESHUTDOWN`; one that is no socket, the kernel's
    // answer. Technique: state transition over sockets of the test's.
    // Oracle: specification (libudev takes root's messages alone).
    #[test]
    fn a_wait_passes_another_user_s_message_over_and_says_an_end() {
        let (ours, theirs) = UnixDatagram::pair().expect("a pair");
        ours.set_nonblocking(true).expect("not waiting");
        udev::restrict(&ours, super::SUBSYSTEM).expect("udev's filter");
        let announcements = Announcements::over(OwnedFd::from(ours));
        theirs.send(&event("usb")).expect("sent");
        // The test is no root -- the gates run as a user --, so its event
        // is another user's.
        let uid = atomos_syscall::process::getuid().as_raw();
        assert_eq!(announcements.next(), Ok(uid == 0));
        let (written, read) = UnixStream::pair().expect("a pair");
        written.shutdown(std::net::Shutdown::Write).expect("shut");
        assert_eq!(
            Announcements::over(OwnedFd::from(read)).next(),
            Err(Errno::SHUTDOWN)
        );
        let (pipe, mut writer) = std::io::pipe().expect("a pipe");
        std::io::Write::write_all(&mut writer, b"x").expect("written");
        assert_eq!(
            Announcements::over(OwnedFd::from(pipe)).next(),
            Err(Errno::NOTSOCK)
        );
    }
}
