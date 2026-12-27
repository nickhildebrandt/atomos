// SPDX-License-Identifier: Apache-2.0

//! The kernel's WireGuard devices, over a generic netlink socket of the
//! daemon's own: the family's number asked of its controller, a device
//! dumped and set through the one codec (`atomos_netlink::wireguard`) -- as
//! every program of atomos speaks netlink, the framing and the reading
//! shared, the socket its own (decision 0312).
//!
//! **No key left behind.** The socket asks the kernel to echo a refused
//! request's header alone (`NETLINK_CAP_ACK`), never a setting's key, and
//! its buffer -- which a device's dump says the private key in -- is wiped
//! after every answer and when it goes.

use std::os::fd::OwnedFd;

use atomos_error::said;
use atomos_netlink::generic::controller::{self, Controller, Families};
use atomos_netlink::generic::{Family, Generic as Message};
use atomos_netlink::wireguard::{self, Device, Interface, Part, Setting, Whole};
use atomos_netlink::{
    Answer, Heard, NLM_F_ACK, NLM_F_DUMP, NetlinkDeserializable, NetlinkSerializable, Requests,
};
use atomos_secret::Zeroize as _;
use atomos_syscall::net::netlink::{GENERIC, SocketAddrNetlink, Switch};
use atomos_syscall::net::{RecvFlags, Waiting};
use atomos_syscall_process::Errno;

/// The most the kernel sends in one datagram, until a larger one is read
/// (`netlink_dump`, `SKB_WITH_OVERHEAD(32768)`); a peek says the size of
/// one that is larger all the same.
const DATAGRAM: usize = 32 * 1024;

/// A generic netlink socket that speaks WireGuard's family.
pub(super) struct Kernel {
    fd: OwnedFd,
    requests: Requests,
    buffer: Vec<u8>,
    /// The family's number, as its controller said it.
    family: u16,
}

impl Kernel {
    /// A socket of the network namespace the daemon is in, and the number
    /// of WireGuard's family there.
    ///
    /// # Errors
    ///
    /// Why the socket was not made, or the family is none -- its module not
    /// loaded (`ENOENT`).
    pub(super) fn new() -> Result<Self, String> {
        let mut kernel = Self::opened()?;
        kernel.family = kernel.resolved(Part::NAME)?;
        Ok(kernel)
    }

    /// A socket of no family yet.
    fn opened() -> Result<Self, String> {
        let made = atomos_syscall::net::netlink::socket(GENERIC, Waiting::Blocks);
        let fd = told("a socket", made)?;
        // The kernel's words with a refusal, and the refused request's
        // header alone in it.
        for switch in [
            Switch::ExtendedAcknowledgement,
            Switch::CappedAcknowledgement,
        ] {
            let set = atomos_syscall::net::netlink::set_switch(&fd, switch, true);
            told("its switches", set)?;
        }
        let bound = atomos_syscall::net::bind(&fd, &SocketAddrNetlink::new(0, 0));
        told("its address", bound)?;
        Ok(Self {
            fd,
            requests: Requests::default(),
            buffer: vec![0; DATAGRAM],
            family: 0,
        })
    }

    /// The number of the family named `name`, as its controller says it.
    fn resolved(&mut self, name: &str) -> Result<u16, String> {
        let mut families = Families::new();
        self.asked(
            controller::family(name).map_err(|error| said(&error))?,
            NLM_F_ACK,
            |answer: Message<Controller>| families.heard(&answer.message),
        )?;
        let number = families.resolved(name).map(|resolved| resolved.number);
        number.ok_or_else(|| format!("the controller said no family {name}"))
    }

    /// The device `interface` as the kernel holds it, each part of its dump
    /// taken in as it is read; asked again where the kernel changed it
    /// meanwhile.
    ///
    /// # Errors
    ///
    /// The kernel's refusal -- `ENODEV` for no such device, `EOPNOTSUPP`
    /// for one of another kind --, and parts that make no device.
    pub(super) fn device(&mut self, interface: Interface<'_>) -> Result<Device, String> {
        let command = wireguard::device(interface).map_err(|error| said(&error))?;
        let whole = atomos_netlink::redumped(|| {
            let mut whole = Whole::default();
            let request = command.clone().to(self.family);
            let answer = self.asked(request, NLM_F_DUMP, |part: Message<Part>| {
                whole.take(part.message);
            });
            self.wipe();
            Ok((whole, answer.map_err(Unread)?))
        })
        .map_err(|Unread(why)| why)?;
        whole.device().map_err(|error| said(&error))
    }

    /// `setting` written, request after request, each acknowledged before
    /// the next is sent.
    ///
    /// # Errors
    ///
    /// A setting past the bounds, and the kernel's first refusal.
    pub(super) fn set(&mut self, setting: &Setting<'_>) -> Result<(), String> {
        for command in setting.commands().map_err(|error| said(&error))? {
            let asked = self.asked(command.to(self.family), NLM_F_ACK, drop::<Message<Part>>);
            self.wipe();
            asked?;
        }
        Ok(())
    }

    /// `message` sent with `flags`, and its answer read to its end, each of
    /// its messages handed to `each`: the answer, read.
    #[expect(
        clippy::disallowed_methods,
        reason = "the test daemon asks the kernel's WireGuard family over generic netlink for a card's state, a netlink request (ci/raw-datagram-senders.tsv)"
    )]
    fn asked<T: NetlinkDeserializable>(
        &mut self,
        message: impl NetlinkSerializable,
        flags: u16,
        mut each: impl FnMut(T),
    ) -> Result<Answer, String> {
        let request = self.requests.framed(message, flags);
        let sent =
            atomos_syscall::net::sendto(&self.fd, request.bytes(), &SocketAddrNetlink::new(0, 0));
        told("a request", sent)?;
        let mut answer = request.answer();
        loop {
            let size = self.received()?;
            match answer
                .read(&self.buffer[..size], &mut each)
                .map_err(|error| said(&error))?
            {
                Heard::Acknowledged | Heard::Dumped => return Ok(answer),
                Heard::Continues => {}
            }
        }
    }

    /// One datagram read whole, however large: its size peeked at first,
    /// and a buffer too small replaced by one of its size, the one it
    /// leaves wiped.
    fn received(&mut self) -> Result<usize, String> {
        let peeked = RecvFlags::PEEK | RecvFlags::TRUNC;
        let peeked = atomos_syscall::net::recv(&self.fd, &mut self.buffer[..], peeked);
        let (_, size) = told("an answer", peeked)?;
        if size > self.buffer.len() {
            self.wipe();
            self.buffer = vec![0; size];
        }
        let read = atomos_syscall::net::recv(&self.fd, &mut self.buffer[..], RecvFlags::empty());
        let (size, _) = told("an answer", read)?;
        Ok(size)
    }

    /// The buffer every answer is read into, wiped.
    fn wipe(&mut self) {
        self.buffer.as_mut_slice().zeroize();
    }
}

/// What a call of the socket's `returned`, its failure said with `what` it
/// was of the socket.
fn told<T>(what: &str, returned: Result<T, Errno>) -> Result<T, String> {
    returned.map_err(|error| format!("generic netlink, {what}: {}", said(&error)))
}

/// A dump that made no device: why, said -- the kernel's refusal, or its
/// change of the device during every dump ([`atomos_netlink::DUMPS`]).
struct Unread(String);

impl From<atomos_netlink::Interrupted> for Unread {
    fn from(interrupted: atomos_netlink::Interrupted) -> Self {
        Self(said(&interrupted))
    }
}

/// What the socket last read may have said a key: wiped as it goes.
impl Drop for Kernel {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[cfg(test)]
mod tests {
    use atomos_netlink::generic::controller;

    use super::{Kernel, Unread, told};

    /// Verifies: REQ-TEST-875. Technique: boundary. Oracle: observation.
    /// An answer larger than the buffer grows it and is read whole -- the
    /// controller's of its own family, which every kernel has and no
    /// privilege is needed to ask --, and the buffer is wiped of it; a
    /// family that is none is the kernel's refusal, said; a dump the kernel
    /// changed every time is said so.
    #[test]
    fn an_answer_larger_than_the_buffer_grows_it_and_is_wiped_of_it() {
        let mut kernel = Kernel::opened().expect("a generic netlink socket");
        kernel.buffer = vec![0; 16];
        assert_eq!(kernel.resolved("nlctrl"), Ok(controller::NUMBER));
        assert!(kernel.buffer.len() > 16);
        assert!(kernel.buffer.iter().any(|byte| *byte != 0));
        kernel.wipe();
        assert!(kernel.buffer.iter().all(|byte| *byte == 0));
        let why = kernel.resolved("atomos-none").expect_err("no such family");
        assert!(why.contains("(os error 2)"), "{why}");
        let Unread(why) = Unread::from(atomos_netlink::Interrupted);
        assert_eq!(
            why,
            "the kernel changed its tables during every one of 8 dumps"
        );
    }

    /// Verifies: REQ-TEST-875. Technique: partition. Oracle: specification.
    /// A call of the socket the kernel refused is said with what it was of
    /// the socket and the kernel's words; one it took is handed on.
    #[test]
    fn a_refused_call_of_the_socket_is_said_with_what_it_was() {
        let refused = told::<()>("a request", Err(atomos_syscall_process::Errno::NOBUFS));
        let why = refused.expect_err("refused");
        assert!(why.starts_with("generic netlink, a request: "), "{why}");
        assert!(why.ends_with("(os error 105)"), "{why}");
        assert_eq!(told("an answer", Ok(7)), Ok(7));
    }
}
