// SPDX-License-Identifier: Apache-2.0

//! The generic families over one socket of the process's: each asked by
//! the number its controller says, known once and kept as the kernel is
//! (decision 0360). The controller's announcements -- a family registered
//! anew, gone, its groups added and removed -- are heard on a socket of
//! their own, and read before every request, so that a family is never
//! asked by a number it no longer has; a request the kernel refuses as of
//! no family (`ENOENT`) after a number changed unheard is asked once again
//! by the number the controller says then.
//!
//! What the reconciler's offloads and regulatory domain (roadmap M21.3),
//! the ways out's `WireGuard` writer (M21.10) and the laptop's hotspot ask
//! of ethtool, nl80211 and `wireguard` is to go through [`Generic`]: a
//! `WireGuard` device read whole ([`Generic::wireguard`]) and set in as
//! many requests as its setting takes ([`Generic::set_wireguard`]). Nothing
//! in the service asks it yet: only the tests do, until the writer of the
//! plan's tunnels lands (M21.10's `Left:`).

use atomos_netlink::flags;
use atomos_netlink::generic::controller::{self, Controller, Families, NOTIFY, Resolved};
use atomos_netlink::generic::{Command, Family, Generic as Message};
use atomos_netlink::wireguard::{self, Device, Interface, Part, Setting, Whole};
use atomos_syscall::net::netlink::GENERIC;

use super::{Error, Socket};

/// `ENOENT`: what the kernel answers a request to a family number no
/// family has, and a request for a family by a name none has.
const NO_FAMILY: i32 = 2;

/// The generic families, as one process asks them.
#[derive(Debug)]
pub struct Generic {
    socket: Socket,
    controller: Socket,
    families: Families,
}

impl Generic {
    /// A socket for the generic families of the network namespace the
    /// process is in, and one that hears their controller.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`].
    pub fn new() -> Result<Self, Error> {
        Ok(Self {
            socket: Socket::of(GENERIC)?,
            controller: Socket::member(GENERIC, NOTIFY)?,
            families: Families::new(),
        })
    }

    /// The families as the controller's announcements say them now: every
    /// one heard is kept, and an overrun forgets every family, each asked
    /// again when it is next needed ([`Families::overran`]).
    fn current(&mut self) -> Result<(), Error> {
        let families = &mut self.families;
        let overrun = self
            .controller
            .heard(|announced: Message<Controller>| families.heard(&announced.message))?;
        self.families.overran(overrun);
        Ok(())
    }

    /// The family named `name`: as known, or asked of the controller.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] with `ENOENT` where no family of that name is
    /// registered -- its module not loaded --, and what [`Socket::ask`]
    /// fails with.
    pub fn resolved(&mut self, name: &str) -> Result<Resolved, Error> {
        self.current()?;
        if let Some(known) = self.families.resolved(name) {
            return Ok(known.clone());
        }
        let request = controller::family(name)?;
        let families = &mut self.families;
        self.socket.ask(
            &request,
            flags::ACKNOWLEDGE,
            &format!("the generic family {name}"),
            |answer: Message<Controller>| families.heard(&answer.message),
        )?;
        self.families
            .resolved(name)
            .cloned()
            .ok_or(Error::Undecodable)
    }

    /// The number of the multicast group `group` of the family named
    /// `family`.
    ///
    /// # Errors
    ///
    /// What [`Generic::resolved`] fails with, and [`Error::NoGroup`] where
    /// the controller says no such group of the family.
    pub fn group(&mut self, family: &str, group: &str) -> Result<u32, Error> {
        self.resolved(family)?
            .groups
            .get(group)
            .copied()
            .ok_or_else(|| Error::NoGroup {
                family: family.to_owned(),
                group: group.to_owned(),
            })
    }

    /// A socket that hears the announcements of the group `group` of the
    /// family named `family`, of whatever number the controller gives it
    /// (`NETLINK_ADD_MEMBERSHIP`).
    ///
    /// # Errors
    ///
    /// What [`Generic::group`] and [`Socket::member`] fail with.
    pub fn listen(&mut self, family: &str, group: &str) -> Result<Socket, Error> {
        let number = self.group(family, group)?;
        Socket::member(GENERIC, number)
    }

    /// `asked` of the family `F` by the number its controller says; where
    /// the kernel refuses it as of no family and the controller says
    /// another number since, asked once more by that number.
    fn renumbered<F: Family, T>(
        &mut self,
        mut asked: impl FnMut(&mut Socket, u16) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let number = self.resolved(F::NAME)?.number;
        let first = asked(&mut self.socket, number);
        let no_family = matches!(
            &first,
            Err(Error::Refused { source, .. }) if source.raw_os_error() == Some(NO_FAMILY)
        );
        if !no_family {
            return first;
        }
        self.families.forget(F::NAME);
        let again = self.resolved(F::NAME)?.number;
        if again == number {
            return first;
        }
        asked(&mut self.socket, again)
    }

    /// Sends `command` of the family `F` and reads its answer to its
    /// acknowledgement (`NLM_F_ACK`), which ends a request's answer -- the
    /// family's messages in order, none for a command that answers none --,
    /// asked once more where its family's number changed unheard.
    ///
    /// # Errors
    ///
    /// What [`Generic::resolved`] and [`Socket::ask`] fail with.
    pub fn ask<F: Family>(&mut self, command: &Command, what: &str) -> Result<Vec<F>, Error> {
        self.renumbered::<F, _>(|socket, number| {
            let mut messages = Vec::new();
            socket.ask(
                &command.clone().to(number),
                flags::ACKNOWLEDGE,
                what,
                |answer: Message<F>| messages.push(answer.message),
            )?;
            Ok(messages)
        })
    }

    /// The dump `command` of the family `F`: its messages, read again where
    /// the kernel changed what it dumped while it was read, and asked once
    /// more where its family's number changed unheard.
    ///
    /// # Errors
    ///
    /// What [`Generic::resolved`] and [`Socket::dumped`] fail with.
    pub fn dump<F: Family>(&mut self, command: &Command, what: &str) -> Result<Vec<F>, Error> {
        self.renumbered::<F, _>(|socket, number| {
            let messages: Vec<Message<F>> = socket.dumped(&command.clone().to(number), what)?;
            Ok(messages
                .into_iter()
                .map(|message| message.message)
                .collect())
        })
    }
}

impl Generic {
    /// The `WireGuard` device `interface` as the kernel holds it, its dump's
    /// parts made whole; the socket's buffer wiped after it, as the dump
    /// says the device's private key.
    ///
    /// # Errors
    ///
    /// What [`Generic::dump`] fails with -- `ENODEV` for no such device,
    /// `EOPNOTSUPP` for a device of another kind --, and
    /// [`Error::Incoherent`] for parts that make no device within the
    /// bounds.
    pub fn wireguard(&mut self, interface: Interface<'_>) -> Result<Device, Error> {
        let command = wireguard::device(interface)?;
        // Each part taken in as it is read, the bounds held as it comes:
        // never every part of a device past them at once.
        let dumped = self.renumbered::<Part, _>(|socket, number| {
            socket.folded(
                &command.clone().to(number),
                "the dump of a WireGuard device",
                Whole::default,
                |whole, part: Message<Part>| whole.take(part.message),
            )
        });
        self.socket.wipe();
        Ok(dumped?.device()?)
    }

    /// `setting` written to the kernel, request after request, each
    /// acknowledged before the next is sent; the first the kernel refuses
    /// ends it.
    ///
    /// # Errors
    ///
    /// [`Error::Unwritable`] for a setting past the bounds or with a name
    /// no attribute says, and what [`Generic::ask`] fails with.
    pub fn set_wireguard(&mut self, setting: &Setting<'_>) -> Result<(), Error> {
        let commands = setting.commands()?;
        for command in &commands {
            let asked = self.ask::<Part>(command, "the setting of a WireGuard device");
            // What the kernel answered a request that carried a key: its
            // acknowledgement alone (`NETLINK_CAP_ACK`), and wiped all the
            // same.
            self.socket.wipe();
            asked?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_netlink::ethtool::{self, Device, Ethtool};
    use atomos_netlink::generic::Command;
    use atomos_netlink::generic::controller::{self, Controller, Described};

    use super::{Error, Generic, NO_FAMILY};

    /// The family named `name` known by `number`, as if the controller had
    /// said so: a number the family no longer has, its announcement unread.
    fn seeded(generic: &mut Generic, name: &str, number: u16) {
        generic.families.heard(&Controller::Family(Described {
            name: name.to_owned(),
            number,
            version: Some(1),
            groups: BTreeMap::new(),
        }));
    }

    /// Verifies: REQ-NETLINK-22. Technique: state-transition. Oracle: specification.
    /// A family known by a number no family has is refused `ENOENT`, and
    /// asked once more by the number its controller says, which answers.
    #[test]
    fn a_family_asked_by_a_number_it_no_longer_has_is_asked_again() {
        let mut generic = Generic::new().expect("generic netlink");
        let number = generic.resolved("ethtool").expect("ethtool").number;
        // The highest number, which the controller gives out last.
        seeded(&mut generic, "ethtool", u16::MAX);
        let answered = generic
            .ask::<Ethtool>(
                &ethtool::link_state_of(Device::Name("lo")).expect("written"),
                "the loopback's link state",
            )
            .expect("answered by the number said");
        assert!(matches!(answered.as_slice(), [Ethtool::LinkState(_)]));
        assert_eq!(generic.resolved("ethtool").expect("ethtool").number, number);
    }

    /// Verifies: REQ-NETLINK-22. Technique: partition. Oracle: specification.
    /// A refusal as of no entry from a family whose number has not changed
    /// is the family's own answer, and stands: the controller's, asked for a
    /// family none has.
    #[test]
    fn a_family_s_own_refusal_as_of_no_entry_stands() {
        let mut generic = Generic::new().expect("generic netlink");
        let command = controller::family("atomos-none").expect("written").message;
        let refused = generic
            .ask::<Controller>(&command, "the generic family atomos-none")
            .expect_err("no such family");
        assert!(matches!(
            &refused,
            Error::Refused { source, .. } if source.raw_os_error() == Some(NO_FAMILY)
        ));
        let dumped = generic
            .dump::<Controller>(&command, "the generic families")
            .expect("every family");
        assert!(
            dumped
                .iter()
                .any(|family| matches!(family, Controller::Family(described) if described.name == "ethtool")),
            "{dumped:?}"
        );
    }

    /// Verifies: REQ-NETLINK-22. Technique: state-transition. Oracle: specification.
    /// A dump of a family known by a number it no longer has is refused
    /// `ENOENT`, and asked once more by the number the controller says:
    /// the controller's own, 0x10.
    #[test]
    fn a_family_dumped_by_a_number_it_no_longer_has_is_dumped_again() {
        let mut generic = Generic::new().expect("generic netlink");
        seeded(&mut generic, "nlctrl", u16::MAX);
        let command = controller::family("nlctrl").expect("written").message;
        let dumped = generic
            .dump::<Controller>(&command, "the generic families")
            .expect("dumped by the number said");
        assert!(dumped.len() > 1, "{dumped:?}");
        assert_eq!(
            generic.resolved("nlctrl").expect("nlctrl").number,
            controller::NUMBER
        );
    }

    /// Verifies: REQ-NETLINK-22. Technique: fault-injection. Oracle: specification.
    /// What the controller's socket hears of a command the controller
    /// reads that is no message of the controller's -- here ethtool's
    /// string sets of the loopback (`ETHTOOL_MSG_STRSET_GET_REPLY`, 1, the
    /// controller's `CTRL_CMD_NEWFAMILY`) -- fails the next request as
    /// undecodable, before anything is asked; ethtool's link state,
    /// command 6, which the controller has not, is passed over.
    #[test]
    fn what_the_controller_s_socket_hears_of_another_family_is_undecodable() {
        let mut generic = Generic::new().expect("generic netlink");
        let number = generic.resolved("ethtool").expect("ethtool").number;
        let link_state = ethtool::link_state_of(Device::Name("lo"))
            .expect("written")
            .to(number);
        // The kernel answers within the send, on the socket that sent.
        let _unread = generic.controller.send(&link_state, 0).expect("sent");
        assert_eq!(
            generic.resolved("ethtool").expect("passed over").number,
            number
        );
        let strings = Command::of::<Ethtool>(1, |writer| {
            // ETHTOOL_A_STRSET_HEADER, its ETHTOOL_A_HEADER_DEV_NAME.
            writer.nest(1, |header| {
                header.string(2, "lo");
            });
        })
        .expect("written")
        .to(number);
        let _unread = generic.controller.send(&strings, 0).expect("sent");
        assert!(matches!(
            generic.resolved("ethtool"),
            Err(Error::Undecodable)
        ));
    }
}
