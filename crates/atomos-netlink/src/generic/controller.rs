// SPDX-License-Identifier: Apache-2.0

//! The generic families' controller (`nlctrl`, `linux/genetlink.h`): the
//! one family whose number is fixed, [`NUMBER`], which says every other's
//! by its name -- its number, its version and its multicast groups -- and
//! announces each family registered and gone, and each group added and
//! removed, to its group [`NOTIFY`].
//!
//! [`Families`] keeps what the controller said, so that a socket asks a
//! family's number once: told by the answer to [`family`], and kept as the
//! kernel is by its announcements -- a family gone is forgotten, one
//! registered again (a module loaded anew takes a new number) known by its
//! new number, its groups added and removed. It does nothing but keep:
//! the socket, its asking and its hearing are the caller's.

use std::collections::BTreeMap;

use super::{Command, Family, Generic, Reader};
use crate::Overrun;
use crate::attributes::{self, Malformed, Overlong};

/// The controller's number (`GENL_ID_CTRL`, `NLMSG_MIN_TYPE`).
pub const NUMBER: u16 = 0x10;

/// The number of the controller's one multicast group, `notify`, which
/// the kernel fixes at the controller's own number: every family
/// registered and gone, every group added and removed.
pub const NOTIFY: u32 = 0x10;

/// `CTRL_CMD_NEWFAMILY`, `CTRL_CMD_DELFAMILY`, `CTRL_CMD_GETFAMILY`,
/// `CTRL_CMD_NEWMCAST_GRP` and `CTRL_CMD_DELMCAST_GRP`.
const NEW_FAMILY: u8 = 1;
const DELETED_FAMILY: u8 = 2;
const GET_FAMILY: u8 = 3;
const NEW_GROUP: u8 = 7;
const DELETED_GROUP: u8 = 8;

/// `CTRL_ATTR_FAMILY_ID`, `CTRL_ATTR_FAMILY_NAME`, `CTRL_ATTR_VERSION` and
/// `CTRL_ATTR_MCAST_GROUPS`; within a group, `CTRL_ATTR_MCAST_GRP_NAME`
/// and `CTRL_ATTR_MCAST_GRP_ID`.
const FAMILY_NUMBER: u16 = 1;
const FAMILY_NAME: u16 = 2;
const VERSION: u16 = 3;
const GROUPS: u16 = 7;
const GROUP_NAME: u16 = 1;
const GROUP_NUMBER: u16 = 2;

/// A family, as the controller says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Described {
    /// Its name.
    pub name: String,
    /// Its number.
    pub number: u16,
    /// Its version, where the message says it (a group's announcement
    /// does not).
    pub version: Option<u32>,
    /// Its multicast groups said, by name: each group's number.
    pub groups: BTreeMap<String, u32>,
}

/// A message of the controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Controller {
    /// A family (`CTRL_CMD_NEWFAMILY`): the answer to [`family`], and the
    /// announcement of one registered.
    Family(Described),
    /// A family gone (`CTRL_CMD_DELFAMILY`).
    Gone(Described),
    /// Groups of a family added (`CTRL_CMD_NEWMCAST_GRP`).
    GroupsAdded(Described),
    /// Groups of a family removed (`CTRL_CMD_DELMCAST_GRP`).
    GroupsRemoved(Described),
}

impl Family for Controller {
    const NAME: &'static str = "nlctrl";
    const VERSION: u8 = 2;

    fn reader(command: u8) -> Option<Reader<Self>> {
        let reader: Reader<Self> = match command {
            NEW_FAMILY => |bytes| described(bytes).map(Self::Family),
            DELETED_FAMILY => |bytes| described(bytes).map(Self::Gone),
            NEW_GROUP => |bytes| described(bytes).map(Self::GroupsAdded),
            DELETED_GROUP => |bytes| described(bytes).map(Self::GroupsRemoved),
            _ => return None,
        };
        Some(reader)
    }
}

/// A family as the controller's attributes say it: its name and number,
/// which each of its messages carries, its version where said, and its
/// groups.
fn described(bytes: &[u8]) -> Result<Described, Malformed> {
    let mut name = None;
    let mut number = None;
    let mut version = None;
    let mut groups = BTreeMap::new();
    for attribute in attributes::read(bytes)? {
        match attribute.kind {
            FAMILY_NAME => name = Some(attribute.string()?),
            FAMILY_NUMBER => number = Some(attribute.u16()?),
            VERSION => version = Some(attribute.u32()?),
            GROUPS => {
                // An array: each element a nest of a group's name and
                // number, under its index.
                for group in attributes::read(attribute.value)? {
                    let said = attributes::by_kind(group.value)?;
                    let name = attributes::string_of(said.get(&GROUP_NAME).ok_or(Malformed)?)?;
                    let number = attributes::u32_of(said.get(&GROUP_NUMBER).ok_or(Malformed)?)?;
                    groups.insert(name, number);
                }
            }
            // Its header's size, its highest attribute, its operations and
            // their policies: nothing atomos asks.
            _ => {}
        }
    }
    Ok(Described {
        name: name.ok_or(Malformed)?,
        number: number.ok_or(Malformed)?,
        version,
        groups,
    })
}

/// The request for the family named `name` (`CTRL_CMD_GETFAMILY`): the
/// kernel answers with [`Controller::Family`], or refuses it with `ENOENT`
/// where no family of that name is registered.
///
/// # Errors
///
/// [`Overlong`] for a name longer than an attribute can hold.
pub fn family(name: &str) -> Result<Generic<Command>, Overlong> {
    Ok(Command::of::<Controller>(GET_FAMILY, |writer| {
        writer.string(FAMILY_NAME, name);
    })?
    .to(NUMBER))
}

/// A family, as a socket knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// Its number.
    pub number: u16,
    /// Its version.
    pub version: u32,
    /// Its multicast groups, by name: each group's number.
    pub groups: BTreeMap<String, u32>,
}

/// The families a socket knows, by name, as the controller said them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Families {
    known: BTreeMap<String, Resolved>,
}

impl Families {
    /// None known.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The family named `name`, where it is known.
    #[must_use]
    pub fn resolved(&self, name: &str) -> Option<&Resolved> {
        self.known.get(name)
    }

    /// The number of the group `group` of the family named `family`, where
    /// both are known.
    #[must_use]
    pub fn group(&self, family: &str, group: &str) -> Option<u32> {
        self.resolved(family)?.groups.get(group).copied()
    }

    /// `command` of the family `F`, to its number, where it is known.
    #[must_use]
    pub fn request<F: Family>(&self, command: Command) -> Option<Generic<Command>> {
        Some(command.to(self.resolved(F::NAME)?.number))
    }

    /// Every family known, by name.
    pub fn known(&self) -> impl Iterator<Item = (&str, &Resolved)> {
        self.known
            .iter()
            .map(|(name, family)| (name.as_str(), family))
    }

    /// What the controller said, kept: a family said is known as it says
    /// it; one gone forgotten, and groups added and removed, each where the
    /// number said is the one known -- a message about a number since
    /// replaced, read late, changes nothing.
    pub fn heard(&mut self, message: &Controller) {
        match message {
            Controller::Family(described) => {
                self.known.insert(
                    described.name.clone(),
                    Resolved {
                        number: described.number,
                        version: described.version.unwrap_or_default(),
                        groups: described.groups.clone(),
                    },
                );
            }
            Controller::Gone(described) => {
                if self.current(described).is_some() {
                    self.known.remove(&described.name);
                }
            }
            Controller::GroupsAdded(described) => {
                if let Some(known) = self.current(described) {
                    known.groups.extend(described.groups.clone());
                }
            }
            Controller::GroupsRemoved(described) => {
                if let Some(known) = self.current(described) {
                    for group in described.groups.keys() {
                        known.groups.remove(group);
                    }
                }
            }
        }
    }

    /// The family `described` names, where it is known by the number it
    /// says.
    fn current(&mut self, described: &Described) -> Option<&mut Resolved> {
        self.known
            .get_mut(&described.name)
            .filter(|known| known.number == described.number)
    }

    /// What an overrun of the socket that hears the controller leaves: a
    /// family's announcement may be among the lost, so every family is
    /// forgotten, and each asked again when it is next needed.
    pub fn overran(&mut self, overrun: Overrun) {
        match overrun {
            Overrun::Lost => self.known.clear(),
            Overrun::None => {}
        }
    }

    /// The family named `name` forgotten, whatever its number: a request
    /// to it the kernel refused as of no family (`ENOENT`), which a family
    /// gone before its announcement was read answers.
    pub fn forget(&mut self, name: &str) {
        self.known.remove(name);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::{Just, Strategy, prop_oneof, proptest};

    use super::{Controller, Described, Families, NOTIFY, NUMBER, Resolved, family};
    use crate::Overrun;
    use crate::attributes::{Malformed, Writer};
    use crate::generic::{Command, Family, Generic};

    /// The attributes the kernel writes for a family (`ctrl_fill_info`):
    /// its number, name, version, header size, highest attribute, and its
    /// groups as an array of nests.
    fn said(name: &str, number: u16, version: Option<u32>, groups: &[(&str, u32)]) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.put(1, &number.to_ne_bytes()).string(2, name);
        if let Some(version) = version {
            writer.u32(3, version);
        }
        writer.u32(4, 0).u32(5, 9);
        if !groups.is_empty() {
            writer.nest(7, |array| {
                for (index, (group, number)) in (1_u16..).zip(groups) {
                    array.nest(index, |nest| {
                        nest.u32(2, *number).string(1, group);
                    });
                }
            });
        }
        writer.bytes().expect("written").into_vec()
    }

    /// Verifies: REQ-NETLINK-22. Technique: exhaustive. Oracle: specification.
    #[test]
    fn the_controller_s_numbers_are_the_kernel_s() {
        let number = |constant: libc::c_int| u16::try_from(constant).expect("a number");
        let command = |constant: libc::c_int| u8::try_from(constant).expect("a command");
        assert_eq!(NUMBER, number(libc::GENL_ID_CTRL));
        assert_eq!(NOTIFY, u32::from(number(libc::GENL_ID_CTRL)));
        assert_eq!(
            [
                super::NEW_FAMILY,
                super::DELETED_FAMILY,
                super::GET_FAMILY,
                super::NEW_GROUP,
                super::DELETED_GROUP,
            ],
            [
                command(libc::CTRL_CMD_NEWFAMILY),
                command(libc::CTRL_CMD_DELFAMILY),
                command(libc::CTRL_CMD_GETFAMILY),
                command(libc::CTRL_CMD_NEWMCAST_GRP),
                command(libc::CTRL_CMD_DELMCAST_GRP),
            ]
        );
        assert_eq!(
            [
                super::FAMILY_NUMBER,
                super::FAMILY_NAME,
                super::VERSION,
                super::GROUPS,
                super::GROUP_NAME,
                super::GROUP_NUMBER,
            ],
            [
                number(libc::CTRL_ATTR_FAMILY_ID),
                number(libc::CTRL_ATTR_FAMILY_NAME),
                number(libc::CTRL_ATTR_VERSION),
                number(libc::CTRL_ATTR_MCAST_GROUPS),
                number(libc::CTRL_ATTR_MCAST_GRP_NAME),
                number(libc::CTRL_ATTR_MCAST_GRP_ID),
            ]
        );
    }

    fn described(
        name: &str,
        number: u16,
        version: Option<u32>,
        groups: &[(&str, u32)],
    ) -> Described {
        Described {
            name: name.to_owned(),
            number,
            version,
            groups: groups
                .iter()
                .map(|(group, number)| ((*group).to_owned(), *number))
                .collect(),
        }
    }

    /// Verifies: REQ-NETLINK-22, REQ-NETLINK-27. Technique: partition. Oracle: specification.
    /// The fuzz target's seeds read as the kernel's answers they stand
    /// for: ethtool's family with its group, acknowledged, and a family none
    /// has refused, as the kernel refuses it: `ENOENT`, with no words.
    #[test]
    fn the_fuzzers_seeds_are_read() {
        let read = |name: &str| {
            let request = family("nl80211").expect("written");
            let mut answer = crate::Requests::default().framed(&request, 0).answer();
            let mut said = Vec::new();
            let heard = answer.read(
                &crate::seed("read_generic_netlink", name),
                |message: Generic<Controller>| said.push(message.message),
            );
            (heard, said)
        };
        let (heard, said) = read("family.bin");
        assert_eq!(heard.expect("read"), crate::Heard::Acknowledged);
        assert_eq!(
            said,
            [Controller::Family(described(
                "ethtool",
                0x14,
                Some(1),
                &[("monitor", 5)]
            ))]
        );
        let (heard, _) = read("refused.bin");
        let refused = heard.expect_err("refused");
        assert_eq!(refused.errno(), Some(2));
        assert_eq!(refused.to_string(), "the kernel refused the request");
    }

    /// Verifies: REQ-NETLINK-22. Technique: partition. Oracle: specification.
    /// `genetlink.h`'s controller: the commands and attributes as the kernel
    /// writes them.
    #[test]
    fn the_controller_s_messages_are_read_as_the_kernel_writes_them() {
        let bytes = said("ethtool", 0x14, Some(1), &[("monitor", 5)]);
        let family = described("ethtool", 0x14, Some(1), &[("monitor", 5)]);
        assert_eq!(
            Controller::read(1, &bytes),
            Ok(Controller::Family(family.clone()))
        );
        assert_eq!(
            Controller::read(2, &bytes),
            Ok(Controller::Gone(family.clone()))
        );
        // A group's announcement says no version (`ctrl_fill_mcgrp_info`).
        let group = said("nl80211", 0x1b, None, &[("config", 4)]);
        assert_eq!(
            Controller::read(7, &group),
            Ok(Controller::GroupsAdded(described(
                "nl80211",
                0x1b,
                None,
                &[("config", 4)]
            )))
        );
        assert!(matches!(
            Controller::read(8, &group),
            Ok(Controller::GroupsRemoved(_))
        ));
        // Commands the controller does not send, or is only asked with.
        for command in [0, 3, 4, 10] {
            assert_eq!(
                Controller::read(command, &bytes),
                Err(Malformed),
                "{command}"
            );
        }
        // A family without its name or its number, or a group without its
        // number, is none.
        let mut nameless = Writer::new();
        nameless.put(1, &0x14_u16.to_ne_bytes());
        assert_eq!(
            Controller::read(1, &nameless.bytes().expect("written")),
            Err(Malformed)
        );
        let mut numberless = Writer::new();
        numberless.string(2, "ethtool");
        assert_eq!(
            Controller::read(1, &numberless.bytes().expect("written")),
            Err(Malformed)
        );
        let mut grouped = Writer::new();
        grouped.put(1, &0x14_u16.to_ne_bytes()).string(2, "ethtool");
        grouped.nest(7, |array| {
            array.nest(1, |nest| {
                nest.string(1, "monitor");
            });
        });
        assert_eq!(
            Controller::read(1, &grouped.bytes().expect("written")),
            Err(Malformed)
        );
    }

    /// Verifies: REQ-NETLINK-22. Technique: partition. Oracle: specification.
    #[test]
    fn a_family_is_asked_by_its_name_of_the_controller_s_number() {
        let request = family("ethtool").expect("written");
        assert_eq!(request.family, NUMBER);
        assert_eq!(request.message.command(), 3);
        assert_eq!(
            request.message.attributes(),
            [12, 0, 2, 0, b'e', b't', b'h', b't', b'o', b'o', b'l', 0]
        );
        assert_eq!(NOTIFY, 0x10);
        assert!(family(&"x".repeat(70_000)).is_err());
    }

    /// Verifies: REQ-NETLINK-22. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_family_said_is_known_until_it_goes_and_a_late_word_of_an_old_number_changes_nothing() {
        let mut families = Families::new();
        assert_eq!(families.resolved("ethtool"), None);
        families.heard(&Controller::Family(described(
            "ethtool",
            20,
            Some(1),
            &[("monitor", 5)],
        )));
        assert_eq!(families.group("ethtool", "monitor"), Some(5));
        assert_eq!(families.group("ethtool", "other"), None);
        assert_eq!(families.group("nl80211", "config"), None);
        let command = Command::of::<Controller>(3, |_| {}).expect("written");
        assert_eq!(
            families.request::<Controller>(command.clone()),
            None,
            "the controller is asked by its fixed number, never resolved"
        );
        families.heard(&Controller::GroupsAdded(described(
            "ethtool",
            20,
            None,
            &[("more", 6)],
        )));
        assert_eq!(families.group("ethtool", "more"), Some(6));
        families.heard(&Controller::GroupsRemoved(described(
            "ethtool",
            20,
            None,
            &[("more", 6)],
        )));
        assert_eq!(families.group("ethtool", "more"), None);
        // Words of a number the family no longer has.
        families.heard(&Controller::Gone(described("ethtool", 19, Some(1), &[])));
        families.heard(&Controller::GroupsAdded(described(
            "ethtool",
            19,
            None,
            &[("old", 2)],
        )));
        assert_eq!(
            families.resolved("ethtool"),
            Some(&Resolved {
                number: 20,
                version: 1,
                groups: BTreeMap::from([("monitor".to_owned(), 5)]),
            })
        );
        assert_eq!(families.known().count(), 1);
        families.heard(&Controller::Gone(described("ethtool", 20, Some(1), &[])));
        assert_eq!(families.resolved("ethtool"), None);
        families.heard(&Controller::GroupsRemoved(described(
            "ethtool",
            20,
            None,
            &[],
        )));
        assert_eq!(families.known().count(), 0);
        families.heard(&Controller::Family(described("ethtool", 21, None, &[])));
        assert_eq!(
            families.resolved("ethtool").map(|known| known.version),
            Some(0)
        );
        families.forget("ethtool");
        assert_eq!(families.resolved("ethtool"), None);
        // An overrun of the controller's socket forgets every family; none
        // forgets none.
        families.heard(&Controller::Family(described("ethtool", 22, Some(1), &[])));
        families.overran(Overrun::None);
        assert_eq!(families.known().count(), 1);
        families.overran(Overrun::Lost);
        assert_eq!(families.known().count(), 0);
    }

    /// One change of the kernel's families in the model below.
    #[derive(Debug, Clone)]
    enum Change {
        Register(usize),
        Unregister(usize),
        AddGroup(usize, usize),
        RemoveGroup(usize, usize),
        /// A request for the family, answered with what the kernel has
        /// when it is asked, and read before any announcement the kernel
        /// makes after it -- and after any number of those before it.
        Ask(usize, usize),
    }

    const NAMES: [&str; 3] = ["ethtool", "nl80211", "wireguard"];
    const GROUPS: [&str; 2] = ["config", "monitor"];

    fn change() -> impl Strategy<Value = Change> {
        let name = 0..NAMES.len();
        let group = 0..GROUPS.len();
        prop_oneof![
            name.clone().prop_map(Change::Register),
            name.clone().prop_map(Change::Unregister),
            (name.clone(), group.clone()).prop_map(|(name, group)| Change::AddGroup(name, group)),
            (name.clone(), group).prop_map(|(name, group)| Change::RemoveGroup(name, group)),
            (name, 0_usize..8).prop_map(|(name, late)| Change::Ask(name, late)),
            Just(Change::Register(0)),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NETLINK-22. Technique: property. Oracle: specification.
        /// Property: a model of the kernel registers and removes families
        /// -- each registration a new number, as the kernel's cyclic
        /// allocation gives it -- and their groups, announcing each change;
        /// a socket's families, told every announcement in the kernel's
        /// order and each answer to a request at any point after the
        /// announcements made before it was asked that the socket read
        /// late, know every family by the kernel's current number and
        /// groups once all is read.
        #[test]
        fn the_families_known_are_the_kernel_s_whatever_order_the_answers_come_in(
            changes in proptest::collection::vec(change(), 0..40),
        ) {
            let mut kernel: BTreeMap<String, Resolved> = BTreeMap::new();
            let mut next = 0x14_u16;
            let mut group_numbers = 2_u32;
            let mut announced: Vec<Controller> = Vec::new();
            // Each answer, with the count of announcements made before it.
            let mut answers: Vec<(usize, Controller)> = Vec::new();
            let describe = |name: &str, family: &Resolved, version: bool| Described {
                name: name.to_owned(),
                number: family.number,
                version: version.then_some(family.version),
                groups: family.groups.clone(),
            };
            for change in changes {
                match change {
                    Change::Register(name) if !kernel.contains_key(NAMES[name]) => {
                        let family = Resolved { number: next, version: 1, groups: BTreeMap::new() };
                        next += 1;
                        announced.push(Controller::Family(describe(NAMES[name], &family, true)));
                        kernel.insert(NAMES[name].to_owned(), family);
                    }
                    Change::Unregister(name) => {
                        if let Some(family) = kernel.remove(NAMES[name]) {
                            announced.push(Controller::Gone(describe(NAMES[name], &family, true)));
                        }
                    }
                    Change::AddGroup(name, group) => {
                        if let Some(family) = kernel.get_mut(NAMES[name])
                            && !family.groups.contains_key(GROUPS[group])
                        {
                            family.groups.insert(GROUPS[group].to_owned(), group_numbers);
                            let mut one = describe(NAMES[name], family, false);
                            one.groups = BTreeMap::from([(GROUPS[group].to_owned(), group_numbers)]);
                            group_numbers += 1;
                            announced.push(Controller::GroupsAdded(one));
                        }
                    }
                    Change::RemoveGroup(name, group) => {
                        if let Some(family) = kernel.get_mut(NAMES[name])
                            && let Some(number) = family.groups.remove(GROUPS[group])
                        {
                            let mut one = describe(NAMES[name], family, false);
                            one.groups = BTreeMap::from([(GROUPS[group].to_owned(), number)]);
                            announced.push(Controller::GroupsRemoved(one));
                        }
                    }
                    Change::Ask(name, late) => {
                        if let Some(family) = kernel.get(NAMES[name]) {
                            let read_after = announced.len().saturating_sub(late);
                            answers.push((read_after, Controller::Family(describe(NAMES[name], family, true))));
                        }
                    }
                    Change::Register(_) => {}
                }
            }
            let mut families = Families::new();
            let mut answers = answers.into_iter().peekable();
            for (index, announcement) in announced.iter().enumerate() {
                while let Some((_, answer)) = answers.next_if(|(after, _)| *after <= index) {
                    families.heard(&answer);
                }
                families.heard(announcement);
            }
            for (_, answer) in answers {
                families.heard(&answer);
            }
            let known: BTreeMap<String, Resolved> = families
                .known()
                .map(|(name, family)| (name.to_owned(), family.clone()))
                .collect();
            proptest::prop_assert_eq!(known, kernel);
        }
    }
}
