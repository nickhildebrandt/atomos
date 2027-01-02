// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! rustix has no PPP (roadmap M21.7).
//!
//! The kernel's PPP, `ppp_generic` (its documentation's `ppp_generic.rst`):
//! a PPPoE session's channel and the unit -- the `ppp<n>` network card --
//! whose packets it carries, as a PPPoE client sets them up after its
//! discovery (decision 0145):
//!
//! 1. an `AF_PPPOX` socket connected to the session
//!    ([`SocketAddrPppoe`](crate::net::SocketAddrPppoe)), whose channel's
//!    index [`get_channel`] says;
//! 2. `/dev/ppp` attached to that channel ([`attach_channel`]): the
//!    session's own PPP packets -- LCP, the authentication, IPCP -- read
//!    from it and written to it;
//! 3. `/dev/ppp` made a new unit ([`new_unit`]), and the channel connected
//!    to it ([`connect`]): the unit's network packets go by the channel;
//! 4. the unit's maximum receive unit ([`set_mru`]) and what it does with
//!    each network protocol's packets ([`set_np_mode`]) as the negotiation
//!    settles them; how long it has been idle ([`get_idle`]) for the
//!    session's watch.
//!
//! A channel and a unit are each a descriptor of `/dev/ppp` of its own
//! type, so that a call of one is never made on the other. Opening
//! `/dev/ppp` needs `CAP_NET_ADMIN` in the opener's user namespace; its
//! `ioctl`s then check none, and a channel or a unit is found in the
//! network namespace of the process that asks.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::time::Duration;

use atomos_syscall_process::Errno;

use crate::fs::{Mode, OFlags};
use crate::net::Waiting;
use crate::raw;

/// The kernel's PPP device.
const DEVICE: &str = "/dev/ppp";

/// `/dev/ppp` attached to a PPP channel ([`attach_channel`]): the channel's
/// own PPP packets read from it and written to it, a packet a read or a
/// write, its protocol field first.
#[derive(Debug)]
pub struct Channel {
    file: OwnedFd,
}

impl AsFd for Channel {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

/// `/dev/ppp` made a PPP unit ([`new_unit`]): the network card `ppp<n>`,
/// for as long as the descriptor is open.
#[derive(Debug)]
pub struct Unit {
    file: OwnedFd,
    number: u32,
}

impl Unit {
    /// Its number: the network card is `ppp<number>`.
    #[must_use]
    pub const fn number(&self) -> u32 {
        self.number
    }
}

impl AsFd for Unit {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

/// A network protocol PPP carries, by its number in PPP's protocol field
/// (RFC 1661, RFC 1332, RFC 5072).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetworkProtocol {
    /// IPv4, `PPP_IP`.
    Ipv4,
    /// IPv6, `PPP_IPV6`.
    Ipv6,
}

impl NetworkProtocol {
    /// Its number.
    const fn number(self) -> libc::c_int {
        match self {
            Self::Ipv4 => 0x21,
            Self::Ipv6 => 0x57,
        }
    }
}

/// What a unit does with a network protocol's packets, `enum NPmode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetworkProtocolMode {
    /// `NPMODE_PASS`: they pass, the protocol negotiated.
    Pass,
    /// `NPMODE_DROP`: they are dropped silently.
    Drop,
    /// `NPMODE_ERROR`: they are dropped, and a send fails.
    Error,
    /// `NPMODE_QUEUE`: they wait, the protocol being negotiated again.
    Queue,
}

impl NetworkProtocolMode {
    /// Its value in `enum NPmode`.
    const fn value(self) -> libc::c_int {
        match self {
            Self::Pass => 0,
            Self::Drop => 1,
            Self::Error => 2,
            Self::Queue => 3,
        }
    }
}

/// How long a unit has sent and received no data packet, in whole seconds,
/// as `PPPIOCGIDLE` says it; `None` for a way no data packet has gone yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Idle {
    /// Since it last sent one.
    pub sent: Option<Duration>,
    /// Since it last received one.
    pub received: Option<Duration>,
}

/// The seconds the kernel said for one way, read against `uptime`, the
/// machine's time since it started (`CLOCK_MONOTONIC`). Before a data
/// packet went that way, the kernel counts from the start of its tick
/// count, which begins five minutes short of its wrap at 2^32 ticks, not at
/// nought: a guest measured 17,179,571 seconds, about 199 days, two seconds
/// after its start. A time since a packet the machine carried is never more
/// than the machine has been up; one more than that by over a second -- the
/// tick count and the clock each round down -- is none.
fn idle_of(seconds: i64, uptime: Duration) -> Result<Option<Duration>, Errno> {
    let idle = Duration::from_secs(u64::try_from(seconds).map_err(|_| Errno::INVAL)?);
    Ok((idle.saturating_sub(uptime) <= Duration::from_secs(1)).then_some(idle))
}

/// The request [`get_idle`] makes of a unit (`PPPIOCGIDLE64`): what a
/// seccomp filter that allows that call alone of a unit names.
pub const GET_IDLE_REQUEST: libc::Ioctl = raw::ppp::GET_IDLE;

/// `/dev/ppp` opened, read and written, closed when the process executes a
/// program; its reads wait as `waiting` says.
fn opened(device: &str, waiting: Waiting) -> Result<OwnedFd, Errno> {
    let waits = match waiting {
        Waiting::Blocks => OFlags::empty(),
        Waiting::Returns => OFlags::NONBLOCK,
    };
    crate::fs::open(device, OFlags::RDWR | waits, Mode::from_raw_mode(0))
}

/// A count the kernel keeps as a non-negative `int`, handed to it.
fn count(value: u32) -> Result<libc::c_int, Errno> {
    libc::c_int::try_from(value).map_err(|_| Errno::INVAL)
}

/// A count the kernel wrote as a non-negative `int`.
fn counted(value: libc::c_int) -> Result<u32, Errno> {
    u32::try_from(value).map_err(|_| Errno::INVAL)
}

/// `ioctl(PPPIOCGCHAN)`: the index of the PPP channel a connected `PPPoX`
/// socket is.
///
/// # Errors
///
/// What the kernel answered: `ENOTCONN` for a socket connected to no
/// session, [`Errno::NOTTY`] for a descriptor of no `PPPoX` socket.
pub fn get_channel(socket: impl AsFd) -> Result<u32, Errno> {
    let mut index = -1;
    raw::ppp::get_channel(socket.as_fd(), &mut index)?;
    counted(index)
}

/// `/dev/ppp` opened, and `ioctl(PPPIOCATTCHAN)`: attached to the channel of
/// `index` ([`get_channel`]).
///
/// # Errors
///
/// [`Errno::INVAL`] for an index no `int` holds; what the kernel answered:
/// [`Errno::NXIO`] for no channel of that index in the caller's network
/// namespace, [`Errno::PERM`] without `CAP_NET_ADMIN` in the caller's user
/// namespace, [`Errno::NOENT`] where the kernel has no PPP.
pub fn attach_channel(index: u32, waiting: Waiting) -> Result<Channel, Errno> {
    attach_channel_of(DEVICE, index, waiting)
}

/// [`attach_channel`] of the device at `device`.
fn attach_channel_of(device: &str, index: u32, waiting: Waiting) -> Result<Channel, Errno> {
    let index = count(index)?;
    let file = opened(device, waiting)?;
    raw::ppp::attach_channel(file.as_fd(), index)?;
    Ok(Channel { file })
}

/// `/dev/ppp` opened, and `ioctl(PPPIOCNEWUNIT)`: a new unit, whichever
/// number is free.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] without `CAP_NET_ADMIN` in
/// the caller's user namespace, [`Errno::NOENT`] where the kernel has no
/// PPP.
pub fn new_unit(waiting: Waiting) -> Result<Unit, Errno> {
    new_unit_of(DEVICE, waiting)
}

/// [`new_unit`] of the device at `device`.
fn new_unit_of(device: &str, waiting: Waiting) -> Result<Unit, Errno> {
    let file = opened(device, waiting)?;
    let mut number = -1;
    raw::ppp::new_unit(file.as_fd(), &mut number)?;
    Ok(Unit {
        file,
        number: counted(number)?,
    })
}

/// `file` -- a descriptor another process handed over, or a store kept
/// across a restart -- as the unit it is, its number asked of the kernel
/// (`ioctl(PPPIOCGUNIT)`): a descriptor that is no unit is refused, so that
/// a [`Unit`] is always one.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOTTY`] for a descriptor of no PPP,
/// and for a `/dev/ppp` that is no unit -- a channel, or one neither yet.
pub fn handed_unit(file: OwnedFd) -> Result<Unit, Errno> {
    let mut number = -1;
    raw::ppp::get_unit(file.as_fd(), &mut number)?;
    Ok(Unit {
        file,
        number: counted(number)?,
    })
}

/// `ioctl(PPPIOCCONNECT)`: `channel` connected to `unit`, whose network
/// packets it carries from then on.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for a channel connected to a
/// unit already, [`Errno::NXIO`] for a unit gone.
pub fn connect(channel: &Channel, unit: &Unit) -> Result<(), Errno> {
    raw::ppp::connect(channel.as_fd(), count(unit.number)?)
}

/// `ioctl(PPPIOCSMRU)`: the most bytes a packet the unit receives may have,
/// the MRU LCP negotiated (RFC 1661, RFC 4638).
///
/// # Errors
///
/// What the kernel answered.
pub fn set_mru(unit: &Unit, mru: u16) -> Result<(), Errno> {
    raw::ppp::set_mru(unit.as_fd(), libc::c_int::from(mru))
}

/// `ioctl(PPPIOCSNPMODE)`: what `unit` does with `protocol`'s packets.
///
/// # Errors
///
/// What the kernel answered.
pub fn set_np_mode(
    unit: &Unit,
    protocol: NetworkProtocol,
    mode: NetworkProtocolMode,
) -> Result<(), Errno> {
    raw::ppp::set_np_mode(
        unit.as_fd(),
        &raw::ppp::NetworkProtocolRequest {
            protocol: protocol.number(),
            mode: mode.value(),
        },
    )
}

/// `ioctl(PPPIOCGIDLE)`: how long `unit` has sent and received no data
/// packet -- the session's watch asks the peer whether it is there after
/// a while of nothing received (decision 0145) -- read against the
/// machine's time since it started.
///
/// # Errors
///
/// What the kernel answered; [`Errno::INVAL`] for a time below nought,
/// which the kernel never says.
pub fn get_idle(unit: &Unit) -> Result<Idle, Errno> {
    let mut idle = raw::ppp::Idle::default();
    raw::ppp::get_idle(unit.as_fd(), &mut idle)?;
    let now = crate::time::clock_gettime(crate::time::ClockId::Monotonic)?;
    let uptime = Duration::from_secs(u64::try_from(now.tv_sec).map_err(|_| Errno::INVAL)?);
    Ok(Idle {
        sent: idle_of(idle.sent, uptime)?,
        received: idle_of(idle.received, uptime)?,
    })
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;

    use atomos_syscall_process::Errno;

    use super::{Channel, NetworkProtocol, NetworkProtocolMode, Unit};
    use crate::fs::OFlags;
    use crate::io::FdFlags;
    use crate::net::Waiting;
    use crate::raw::ppp as raw;

    /// A descriptor of no PPP: a pipe's end.
    fn no_ppp() -> OwnedFd {
        OwnedFd::from(std::io::pipe().expect("a pipe").0)
    }

    /// Verifies: REQ-SYSCALL-4. Technique: partition. Oracle: specification.
    #[test]
    fn each_request_is_the_kernel_s_and_says_the_size_of_its_argument() {
        use linux_raw_sys::ioctl as kernel;
        // `_IOC`'s size field, bits 16 to 29: the bytes the kernel copies.
        let size = |request: libc::Ioctl| usize::try_from((request >> 16) & 0x3fff).expect("small");
        for (ours, theirs, argument) in [
            (
                raw::GET_CHANNEL,
                kernel::PPPIOCGCHAN,
                size_of::<libc::c_int>(),
            ),
            (
                raw::ATTACH_CHANNEL,
                kernel::PPPIOCATTCHAN,
                size_of::<libc::c_int>(),
            ),
            (
                raw::CONNECT,
                kernel::PPPIOCCONNECT,
                size_of::<libc::c_int>(),
            ),
            (
                raw::NEW_UNIT,
                kernel::PPPIOCNEWUNIT,
                size_of::<libc::c_int>(),
            ),
            (raw::GET_UNIT, kernel::PPPIOCGUNIT, size_of::<libc::c_int>()),
            (raw::SET_MRU, kernel::PPPIOCSMRU, size_of::<libc::c_int>()),
            (raw::GET_IDLE, kernel::PPPIOCGIDLE64, size_of::<raw::Idle>()),
            (
                super::GET_IDLE_REQUEST,
                kernel::PPPIOCGIDLE64,
                size_of::<raw::Idle>(),
            ),
            (
                raw::SET_NP_MODE,
                kernel::PPPIOCSNPMODE,
                size_of::<raw::NetworkProtocolRequest>(),
            ),
        ] {
            assert_eq!(ours, libc::Ioctl::from(theirs));
            assert_eq!(size(ours), argument, "{ours:#x}");
        }
        // On a 64-bit `time_t`, the request a C program names.
        assert_eq!(kernel::PPPIOCGIDLE, kernel::PPPIOCGIDLE64);
        // if_ppp.h's two-`__s64` and two-`int` structures.
        assert_eq!(size_of::<raw::Idle>(), 16);
        assert_eq!(size_of::<raw::NetworkProtocolRequest>(), 8);
    }

    /// Verifies: REQ-SYSCALL-4. Technique: partition. Oracle: specification.
    #[test]
    fn the_protocols_and_modes_are_ppp_s_numbers() {
        // RFC 1332 (IPCP: IPv4 is 0x0021), RFC 5072 (IPv6 is 0x0057); and
        // if_ppp.h's `enum NPmode` in its order.
        assert_eq!(NetworkProtocol::Ipv4.number(), 0x0021);
        assert_eq!(NetworkProtocol::Ipv6.number(), 0x0057);
        assert_eq!(
            [
                NetworkProtocolMode::Pass,
                NetworkProtocolMode::Drop,
                NetworkProtocolMode::Error,
                NetworkProtocolMode::Queue,
            ]
            .map(NetworkProtocolMode::value),
            [0, 1, 2, 3]
        );
    }

    /// Verifies: REQ-SYSCALL-4. Technique: partition. Oracle: observation.
    #[test]
    fn a_call_on_a_descriptor_of_no_ppp_is_refused_by_the_kernel() {
        // What is not `/dev/ppp` -- a file, a pipe -- has none of PPP's
        // requests: the kernel answers `ENOTTY`, the call made.
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("not-ppp");
        std::fs::write(&file, b"").expect("written");
        let file = file.to_str().expect("a path of UTF-8");
        assert_eq!(
            super::attach_channel_of(file, 1, Waiting::Blocks).map(drop),
            Err(Errno::NOTTY)
        );
        assert_eq!(
            super::new_unit_of(file, Waiting::Blocks).map(drop),
            Err(Errno::NOTTY)
        );
        assert_eq!(super::get_channel(no_ppp()), Err(Errno::NOTTY));
        assert_eq!(super::handed_unit(no_ppp()).map(drop), Err(Errno::NOTTY));
        let channel = Channel { file: no_ppp() };
        let unit = Unit {
            file: no_ppp(),
            number: 0,
        };
        assert_eq!(unit.number(), 0);
        assert_eq!(super::connect(&channel, &unit), Err(Errno::NOTTY));
        assert_eq!(super::set_mru(&unit, 1492), Err(Errno::NOTTY));
        assert_eq!(
            super::set_np_mode(&unit, NetworkProtocol::Ipv4, NetworkProtocolMode::Pass),
            Err(Errno::NOTTY)
        );
        assert_eq!(super::get_idle(&unit), Err(Errno::NOTTY));
        // No device there: the kernel without PPP.
        let absent = directory.path().join("ppp");
        assert_eq!(
            super::new_unit_of(absent.to_str().expect("UTF-8"), Waiting::Blocks).map(drop),
            Err(Errno::NOENT)
        );
    }

    /// Verifies: REQ-SYSCALL-4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_number_no_int_holds_is_refused_before_any_call() {
        // The kernel keeps a channel's index and a unit's number as an
        // `int`: the largest is handed on, one more is refused here.
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("not-ppp");
        std::fs::write(&file, b"").expect("written");
        let file = file.to_str().expect("UTF-8");
        let largest = u32::try_from(i32::MAX).expect("positive");
        assert_eq!(
            super::attach_channel_of(file, largest, Waiting::Blocks).map(drop),
            Err(Errno::NOTTY)
        );
        assert_eq!(
            super::attach_channel_of("/nonexistent/ppp", largest + 1, Waiting::Blocks).map(drop),
            Err(Errno::INVAL)
        );
        let beyond = Unit {
            file: no_ppp(),
            number: largest + 1,
        };
        assert_eq!(
            super::connect(&Channel { file: no_ppp() }, &beyond),
            Err(Errno::INVAL)
        );
        assert_eq!(super::counted(-1), Err(Errno::INVAL));
        assert_eq!(super::counted(i32::MAX), Ok(largest));
    }

    /// Verifies: REQ-SYSCALL-4. Technique: boundary. Oracle: specification.
    #[test]
    fn an_idle_time_longer_than_the_machine_has_been_up_is_none() {
        use std::time::Duration;
        let up = Duration::from_secs(100);
        // What a guest's kernel said of a unit that carried no data packet
        // yet, two seconds after its start (HZ 250): none.
        assert_eq!(super::idle_of(17_179_571, Duration::from_secs(2)), Ok(None));
        // HZ 1000's least such value, about 49.7 days less five minutes.
        assert_eq!(super::idle_of(4_294_667, up), Ok(None));
        assert_eq!(super::idle_of(0, up), Ok(Some(Duration::ZERO)));
        assert_eq!(super::idle_of(101, up), Ok(Some(Duration::from_secs(101))));
        assert_eq!(super::idle_of(102, up), Ok(None));
        assert_eq!(super::idle_of(-1, up), Err(Errno::INVAL));
    }

    /// Verifies: REQ-SYSCALL-4. Technique: partition. Oracle: observation.
    #[test]
    fn the_device_is_opened_closed_on_exec_and_waiting_as_asked() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("device");
        std::fs::write(&file, b"").expect("written");
        let file = file.to_str().expect("UTF-8");
        for (waiting, returns) in [(Waiting::Blocks, false), (Waiting::Returns, true)] {
            let opened = super::opened(file, waiting).expect("opened");
            let flags = crate::fs::fcntl_getfl(&opened).expect("its flags");
            assert_eq!(flags.contains(OFlags::NONBLOCK), returns);
            assert!(flags.contains(OFlags::RDWR));
            assert!(
                crate::io::fcntl_getfd(&opened).is_ok_and(|flags| flags.contains(FdFlags::CLOEXEC))
            );
        }
    }
}
