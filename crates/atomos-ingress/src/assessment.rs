// SPDX-License-Identifier: Apache-2.0

//! The boot's assessment of the ingress program (decision 0086):
//! `atomos-ingress assess <attachment>...`, run once every network's unit
//! and its Kea have started or given up, before `boot-complete.target`.
//!
//! It tells a fault of the version on trial from a fault of the machine's
//! hardware (the classes of research/resilience.md, §2), and fails -- the
//! version on trial falling back -- for the version's alone:
//!
//! - **Protected**: the network's interface is there, its statement names
//!   the port it is on now ([`protected`]), and the kernel runs the
//!   program for it: the program's table names the network on every
//!   interface its frames are judged on, and a pinned link runs the
//!   program on each -- what the kernel says, not what a unit said.
//! - **Absent**, a fault of the hardware: its interface is not there, and
//!   neither is any of its sockets -- its card, or every card of its bond
//!   -- as the machine's binding names them. Said at the journal's critical
//!   level, and no fault of the version: another version would find the
//!   same, and the networks that are there are served (the owner's decision
//!   of 2026-12-16).
//! - **Unmade**, a fault of the version or its configuration: its interface
//!   is not there, and a socket it arrives on is -- a VLAN or a bond
//!   NetworkManager did not make, a card udev did not name.
//! - **Unprotected**, a fault of the version: its interface is there, and
//!   the program does not protect it -- the loader refused, an attach that
//!   failed, a port made again that nothing attached to.
//! - **A card of a bond missing**, a fault of the hardware: the bond a
//!   network is on is there, and a card the machine's binding names for it
//!   is not. Said once for each such card, whatever number of networks
//!   the bond carries, at the journal's critical level, and no fault of the
//!   version: the bond's networks are served on its other cards, and the
//!   card's own unit judges the card once it is here (decision 0086, *A
//!   card of a bond*). Nothing waits for it: this is the boot's one look.
//! - **Unserved**, a fault of the version: the program protects a network
//!   Kea serves, and within [`PATIENCE`] its Kea holds no packet socket on
//!   its interface -- a configuration Kea refuses, a Kea that fails at every
//!   start. Its unit starts it again for as long as it fails and never
//!   fails itself, so the kernel's list of sockets says it, not systemd.
//!
//! What a socket being there means is the card's own: a card on its PCI
//! slot whose driver makes no interface is a card not there, which the
//! previous version shows the same of -- the ambiguous case research §2
//! leaves to that version as an oracle (G1), not decided here.

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_arguments::Invocation;
use atomos_error::said;
use atomos_ingress_definition::attachment::{Attachment, Protection};
use atomos_ingress_definition::protected;
use atomos_journal::Priority;
use atomos_journal::message::ingress::{
    CARD_ABSENT, INGRESS_ASSESSMENT_FAILED, NETWORK_ABSENT, NETWORK_PROTECTED, NETWORK_UNMADE,
    NETWORK_UNPROTECTED, NETWORK_UNSERVED,
};

use crate::program::{Context, Kernel, Unprotected, arrivals, attachments, unrun};
use crate::xdp::ports;

/// How long a protected network's Kea is given to hold its socket: Kea
/// opens it within a second of its start, and where the interface has no
/// address yet ends and is started again by its unit, within five seconds.
pub const PATIENCE: Duration = Duration::from_secs(60);

/// How the journal's text begins where the assessment says, critically,
/// that the network whose interface is `name` has neither its interface
/// nor any of its sockets here: the message
/// [`NETWORK_ABSENT`] by its name, as the program's stream carries it
/// ([`atomos_journal::entry::Entry::text`]), and the interface, which the
/// entry's text begins with -- what a claim finds it by.
#[must_use]
pub fn missing(name: &str) -> String {
    atomos_journal::message::ingress::network_absent_named(name)
}

/// What the assessment found of one network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Assessed {
    /// The program protects it on the port.
    Protected(u32),
    /// Neither its interface nor any of its sockets is there: a fault of
    /// the hardware. The sockets it was looked for by, none where the
    /// machine is not bound.
    Absent(Vec<String>),
    /// Its interface is not there, and these of its sockets are: a fault
    /// of the version or its configuration.
    Unmade(Vec<String>),
    /// It is there, and the program does not protect it, for the reason
    /// given: a fault of the version.
    Unprotected(String),
    /// The program protects it on the port, and its Kea holds no socket on
    /// its interface: a fault of the version.
    Unserved(u32),
}

impl Assessed {
    /// Whether it is a fault of the version on trial.
    #[must_use]
    pub const fn faults_the_version(&self) -> bool {
        matches!(
            self,
            Self::Unmade(_) | Self::Unprotected(_) | Self::Unserved(_)
        )
    }
}

/// What the kernel says of the program's table of networks and of its
/// links, as [`Kernel::entries`] and [`Kernel::linked`] say them, or why it
/// says nothing.
pub type Tables = Result<(BTreeMap<[u32; 2], [u32; 2]>, BTreeMap<u32, u32>), String>;

/// The network of `attachment`, assessed on the machine `context` names,
/// the program's `tables` as the kernel says them.
#[must_use]
pub fn assessed(attachment: &Attachment, context: &Context, tables: &Tables) -> Assessed {
    let interface = &attachment.interface;
    let (port, judged) = match arrivals::<std::io::Error>(attachment, &context.interfaces) {
        Ok(found) => found,
        Err(Unprotected::Absent(_)) => {
            let there: Vec<String> = attachment
                .sockets
                .iter()
                .filter(|socket| ports::card(&context.interfaces, socket).is_some())
                .map(ToString::to_string)
                .collect();
            return if there.is_empty() {
                Assessed::Absent(attachment.sockets.iter().map(ToString::to_string).collect())
            } else {
                Assessed::Unmade(there)
            };
        }
        Err(error) => return Assessed::Unprotected(said(&error)),
    };
    let stated = std::fs::read_to_string(context.protected.join(interface).join(protected::FILE));
    let why = match stated.as_deref().map(protected::read) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Some("its unit did not protect it".to_owned())
        }
        Err(error) => Some(format!("its statement cannot be read: {}", said(&error))),
        Ok(Err(error)) => Some(format!("its statement is none: {}", said(&error))),
        Ok(Ok(stated)) if stated != port => Some(format!(
            "it was protected on the port {stated}, and is on the port {port} now, made again \
             since"
        )),
        Ok(Ok(_)) => None,
    };
    if let Some(why) = why {
        return Assessed::Unprotected(why);
    }
    let (entries, linked) = match tables {
        Ok(tables) => tables,
        Err(why) => {
            return Assessed::Unprotected(format!("the program's tables cannot be read: {why}"));
        }
    };
    let vid = u32::from(attachment.vlan.unwrap_or(0));
    for at in &judged {
        if entries.get(&[*at, vid]).map(|network| network[1]) != Some(attachment.number) {
            return Assessed::Unprotected(format!(
                "the program's table does not name it where its frames arrive, on {at}"
            ));
        }
        if linked.get(at) != Some(at) {
            return Assessed::Unprotected(format!("no link runs the program on {at}"));
        }
    }
    Assessed::Protected(port)
}

/// Each card the machine's binding gives a bond that a network of
/// `attachments` is on -- its interface there, its port a bond -- and that
/// is not here, as the kernel lists interfaces under `interfaces`: its
/// socket and the bond's name, each card once.
fn cardless(attachments: &[Attachment], interfaces: &Path) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for attachment in attachments {
        let Ok((port, _)) = arrivals::<std::io::Error>(attachment, interfaces) else {
            continue;
        };
        let Some(bond) = ports::bond(interfaces, port) else {
            continue;
        };
        for socket in &attachment.sockets {
            let named = socket.to_string();
            if ports::card(interfaces, socket).is_none()
                && !out.iter().any(|(said, _)| *said == named)
            {
                out.push((named, bond.clone()));
            }
        }
    }
    out
}

/// Whether the Kea of the network on `interface` holds a packet socket on
/// it: one bound to the interface's index, owned by the user Kea's state
/// directory is.
///
/// # Errors
///
/// What reading Kea's state directory or the list of sockets fails with;
/// an interface not there is served by nobody.
pub fn kea_serves(context: &Context, interface: &str) -> Result<bool, std::io::Error> {
    let Some(index) = ports::index(&context.interfaces, interface) else {
        return Ok(false);
    };
    let kea = std::fs::metadata(&context.kea)?.uid();
    let listed = std::fs::read_to_string(&context.packets)?;
    Ok(listed.lines().skip(1).any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields.get(4).and_then(|at| at.parse::<u32>().ok()) == Some(index)
            && fields.get(7).and_then(|user| user.parse::<u32>().ok()) == Some(kea)
    }))
}

/// The networks of `found` the program protects and Kea serves whose Kea
/// holds no socket within `patience`, looked for each second: each made
/// [`Assessed::Unserved`].
fn served(context: &Context, found: &mut [(&Attachment, Assessed)], patience: Duration) {
    let started = Instant::now();
    loop {
        let waiting = found.iter().any(|(attachment, assessed)| {
            matches!(assessed, Assessed::Protected(_))
                && attachment.protections.contains(&Protection::Dhcp)
                && !kea_serves(context, &attachment.interface).unwrap_or(false)
        });
        if !waiting || started.elapsed() >= patience {
            break;
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "Kea's packet socket on the network is looked for each second: the kernel \
                      sends no event when a process opens one, and Kea says nothing of it"
        )]
        std::thread::sleep(Duration::from_secs(1));
    }
    for (attachment, assessed) in found.iter_mut() {
        if let Assessed::Protected(port) = *assessed
            && attachment.protections.contains(&Protection::Dhcp)
            && !kea_serves(context, &attachment.interface).unwrap_or(false)
        {
            *assessed = Assessed::Unserved(port);
        }
    }
}

/// The program's table of networks and its links, as `kernel` says them,
/// or why it says nothing, with every cause under it.
fn tables_of<K: Kernel>(kernel: &mut K) -> Tables {
    kernel
        .entries()
        .and_then(|entries| Ok((entries, kernel.linked()?)))
        .map_err(|error| said(&error))
}

/// `assess ATTACHMENT...`, as `invocation`, the tree's reading of the
/// command line, names them: each network assessed -- its Kea given
/// `patience` -- and said, through `kernel`, to `journal`: 0 where no
/// network is a fault of the version, 1 where one is, or where the units
/// name one network twice, said; the usage status, said, where none is.
pub fn run<K: Kernel>(
    invocation: &Invocation,
    context: &Context,
    (kernel, patience): (&mut K, Duration),
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    let attachments = match attachments(invocation) {
        Ok(attachments) => attachments,
        Err(why) => return unrun(&why, journal),
    };
    let tables = tables_of(kernel);
    let mut found: Vec<(&Attachment, Assessed)> = attachments
        .iter()
        .map(|attachment| (attachment, assessed(attachment, context, &tables)))
        .collect();
    served(context, &mut found, patience);
    let mut faulted = Vec::new();
    for (attachment, found) in &found {
        let interface = &attachment.interface;
        let (priority, message, text): (Priority, &'static atomos_catalogue::Entry, String) =
            match found {
                Assessed::Protected(port) => (
                    Priority::Info,
                    &NETWORK_PROTECTED,
                    format!("the ingress program protects {interface} on the port {port}"),
                ),
                Assessed::Absent(sockets) => (
                    Priority::Critical,
                    &NETWORK_ABSENT,
                    if sockets.is_empty() {
                        format!(
                            "{interface}: no interface here, and the machine's binding names none of \
                         its sockets"
                        )
                    } else {
                        format!(
                            "{interface}: no interface here, and none of its sockets is ({})",
                            sockets.join(", ")
                        )
                    },
                ),
                Assessed::Unmade(there) => (
                    Priority::Error,
                    &NETWORK_UNMADE,
                    format!(
                        "{interface} has no interface here, though {} it arrives on is",
                        there.join(", ")
                    ),
                ),
                Assessed::Unprotected(why) => (
                    Priority::Error,
                    &NETWORK_UNPROTECTED,
                    format!(
                        "the ingress program does not protect {interface}, which is there: {why}"
                    ),
                ),
                Assessed::Unserved(port) => (
                    Priority::Error,
                    &NETWORK_UNSERVED,
                    format!(
                        "the ingress program protects {interface} on the port {port}, and its Kea \
                     holds no socket on it within {} s",
                        patience.as_secs()
                    ),
                ),
            };
        journal.say(priority, message, text);
        if found.faults_the_version() {
            faulted.push(interface.as_str());
        }
    }
    for (socket, bond) in cardless(&attachments, &context.interfaces) {
        journal.say(
            Priority::Critical,
            &CARD_ABSENT,
            format!(
                "the card {socket}, which the machine's binding gives the bond {bond}, is not \
                 here: a fault of the machine's hardware or its wiring, which no restart mends \
                 and no other version would -- the version is not faulted for it, the bond's \
                 networks are served on its other cards, and the card is judged by its own unit \
                 once it is here"
            ),
        );
    }
    if faulted.is_empty() {
        return 0;
    }
    journal.say(
        Priority::Error,
        &INGRESS_ASSESSMENT_FAILED,
        format_args!(
            "the ingress program does not protect {} as this version should",
            faulted.join(", ")
        ),
    );
    1
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::time::Duration;

    use atomos_arguments::Invocation;
    use atomos_ingress_definition::attachment::read;
    use atomos_journal::message::ingress::{
        CARD_ABSENT, INGRESS_ASKED_WRONGLY, INGRESS_ASSESSMENT_FAILED, NETWORK_ABSENT,
        NETWORK_PROTECTED, NETWORK_UNMADE, NETWORK_UNPROTECTED, NETWORK_UNSERVED,
    };
    use atomos_journal::{Priority, Recording};

    use super::{Assessed, Tables, assessed, kea_serves, missing, run, tables_of};
    use crate::command_line::COMMAND_LINE;
    use crate::program::{Context, Kernel};
    use crate::statement;
    use crate::xdp::Mode;

    #[derive(Debug, thiserror::Error)]
    #[error("{0}")]
    struct Refused(&'static str);

    /// The kernel's tables as a stand-in says them, or its refusal.
    #[derive(Debug, Default)]
    struct Stand {
        entries: BTreeMap<[u32; 2], [u32; 2]>,
        links: BTreeMap<u32, u32>,
        refuses: bool,
    }

    impl Kernel for Stand {
        type Error = Refused;

        fn load(&mut self, _: &[u8]) -> Result<u64, Refused> {
            Err(Refused("an assessment loads nothing"))
        }

        fn unload(&mut self) -> Result<(), Refused> {
            Err(Refused("an assessment unloads nothing"))
        }

        fn entries(&mut self) -> Result<BTreeMap<[u32; 2], [u32; 2]>, Refused> {
            if self.refuses {
                return Err(Refused("no pins"));
            }
            Ok(self.entries.clone())
        }

        fn enter(&mut self, _: [u32; 2], _: [u32; 2]) -> Result<(), Refused> {
            Err(Refused("an assessment writes nothing"))
        }

        fn remove(&mut self, _: [u32; 2]) -> Result<(), Refused> {
            Err(Refused("an assessment writes nothing"))
        }

        fn linked(&mut self) -> Result<BTreeMap<u32, u32>, Refused> {
            Ok(self.links.clone())
        }

        fn link(&mut self, _: u32) -> Result<Mode, Refused> {
            Err(Refused("an assessment links nothing"))
        }

        fn unlink(&mut self, _: u32) -> Result<(), Refused> {
            Err(Refused("an assessment unlinks nothing"))
        }
    }

    /// A machine under `root`: `lan` at 3, its card at `pci-0000:00:03.0`;
    /// `voice` at 7 on it; the bond `trunk` at 4 holding `eth1` at 5,
    /// `52:54:00:00:00:01`; the card `eth9` at 9, `52:54:00:00:00:09`, whose
    /// VLAN `guests` NetworkManager did not make. `lan`, `voice` and `trunk`
    /// stated.
    fn machine(root: &Path) -> Context {
        let context = Context {
            object: root.join("ingress.o"),
            pins: root.join("bpf"),
            interfaces: root.join("net"),
            protected: root.join("protected"),
            cards: root.join("cards"),
            kea: root.join("kea"),
            packets: root.join("packet"),
        };
        std::fs::create_dir(&context.kea).expect("Kea's state");
        for (name, ifindex, iflink) in [
            ("lan", 3, 3),
            ("voice", 7, 3),
            ("trunk", 4, 4),
            ("eth1", 5, 5),
            ("eth9", 9, 9),
        ] {
            let at = context.interfaces.join(name);
            std::fs::create_dir_all(&at).expect("an interface");
            std::fs::write(at.join("ifindex"), format!("{ifindex}\n")).expect("its index");
            std::fs::write(at.join("iflink"), format!("{iflink}\n")).expect("its link");
        }
        for (card, slot, address) in [
            ("lan", "0000:00:03.0", "52:54:00:00:00:03"),
            ("eth1", "0000:00:05.0", "52:54:00:00:00:01"),
            ("eth9", "0000:00:09.0", "52:54:00:00:00:09"),
        ] {
            let device = root.join("devices").join(slot);
            std::fs::create_dir_all(&device).expect("a card");
            // On the PCI bus, where a card bound by its address is found.
            std::os::unix::fs::symlink("/sys/bus/pci", device.join("subsystem")).expect("its bus");
            let at = context.interfaces.join(card);
            std::os::unix::fs::symlink(&device, at.join("device")).expect("its device");
            std::fs::write(at.join("address"), format!("{address}\n")).expect("its address");
        }
        std::fs::create_dir(context.interfaces.join("trunk").join("bonding")).expect("a bond");
        std::os::unix::fs::symlink(
            "../eth1",
            context.interfaces.join("trunk").join("lower_eth1"),
        )
        .expect("its card");
        for (name, port) in [("lan", 3), ("voice", 3), ("trunk", 4)] {
            std::fs::create_dir_all(context.protected.join(name)).expect("a runtime directory");
            statement::state(&context.protected, name, port).expect("stated");
        }
        context
    }

    /// The tables of a program that protects `lan` (1), `voice` (2) and
    /// `trunk` (3) where their frames arrive.
    fn protecting() -> Stand {
        Stand {
            entries: BTreeMap::from([([3, 0], [1, 1]), ([3, 30], [1, 2]), ([5, 0], [1, 3])]),
            links: BTreeMap::from([(3, 3), (5, 5)]),
            refuses: false,
        }
    }

    /// `assess` with `attachments`, as its tree reads them: its status and
    /// what it said.
    fn ran(attachments: &[&str], context: &Context, kernel: &mut Stand) -> (u8, Recording) {
        let mut journal = Recording::default();
        let code = run(
            &invoked(attachments),
            context,
            (kernel, Duration::ZERO),
            &mut journal,
        );
        (code, journal)
    }

    /// The invocation `assess` with `attachments` is, as its tree reads it.
    fn invoked(attachments: &[&str]) -> Invocation {
        let words: Vec<&str> = std::iter::once("assess")
            .chain(attachments.iter().copied())
            .collect();
        atomos_testkit::command_line::started(&COMMAND_LINE, &words)
            .unwrap_or_else(|why| panic!("{why}"))
    }

    /// The texts of the entries of `message` in `journal`, each asserted
    /// said at `priority`.
    fn texts(
        journal: &Recording,
        message: &atomos_catalogue::Entry,
        priority: Priority,
    ) -> Vec<String> {
        journal
            .of(message)
            .into_iter()
            .map(|entry| {
                assert_eq!(entry.priority, priority, "{entry:?}");
                entry.text.clone()
            })
            .collect()
    }

    #[test]
    fn a_network_there_is_protected_where_the_kernel_runs_the_program_for_it() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        let tables = tables_of(&mut protecting());
        for (written, port) in [
            ("1:lan+pci-0000:00:03.0=early", 3),
            ("2:voice/30+pci-0000:00:03.0=early", 3),
            ("3:trunk+52:54:00:00:00:01~pci=early", 4),
        ] {
            let attachment = read(written).expect("an attachment");
            assert_eq!(
                assessed(&attachment, &context, &tables),
                Assessed::Protected(port)
            );
        }
    }

    #[test]
    fn a_network_there_and_unprotected_is_the_version_s_fault_saying_why() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        let lan = read("1:lan=early").expect("an attachment");
        let why = |tables: &Tables, context: &Context, attachment| match assessed(
            attachment, context, tables,
        ) {
            Assessed::Unprotected(why) => why,
            other => panic!("{other:?}"),
        };
        // No entry where its frames arrive, or none of its number.
        let mut unentered = protecting();
        unentered.entries.insert([3, 0], [1, 9]);
        assert_eq!(
            why(&tables_of(&mut unentered), &context, &lan),
            "the program's table does not name it where its frames arrive, on 3"
        );
        // A link pinned for its port that runs nowhere: detached.
        let mut detached = protecting();
        detached.links.insert(3, 0);
        assert_eq!(
            why(&tables_of(&mut detached), &context, &lan),
            "no link runs the program on 3"
        );
        assert_eq!(
            why(&Err("no pins".to_owned()), &context, &lan),
            "the program's tables cannot be read: no pins"
        );
        // Its statement: none, another port's, none at all, unreadable.
        let tables = tables_of(&mut protecting());
        statement::withdraw(&context.protected, "lan").expect("withdrawn");
        assert_eq!(why(&tables, &context, &lan), "its unit did not protect it");
        statement::state(&context.protected, "lan", 9).expect("stated");
        assert_eq!(
            why(&tables, &context, &lan),
            "it was protected on the port 9, and is on the port 3 now, made again since"
        );
        std::fs::write(context.protected.join("lan").join("port"), "x\n").expect("written");
        assert!(why(&tables, &context, &lan).starts_with("its statement is none: "));
        std::fs::remove_file(context.protected.join("lan").join("port")).expect("removed");
        std::fs::create_dir(context.protected.join("lan").join("port")).expect("a directory");
        assert!(why(&tables, &context, &lan).starts_with("its statement cannot be read: "));
        // A VLAN on a port of its own: on no port.
        let tagged = read("4:eth9/40=early").expect("an attachment");
        assert_eq!(
            why(&tables, &context, &tagged),
            "its interface eth9 is on no port"
        );
    }

    #[test]
    fn a_network_not_there_is_the_hardware_s_fault_unless_its_socket_is_there() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        let tables = tables_of(&mut protecting());
        // The VLAN on eth9's socket, which is there: NetworkManager did not
        // make it.
        let unmade = read("5:guests/20+52:54:00:00:00:09~pci=early").expect("an attachment");
        assert_eq!(
            assessed(&unmade, &context, &tables),
            Assessed::Unmade(vec!["52:54:00:00:00:09".to_owned()])
        );
        // A network on a card that is not there, by its address or its
        // slot, and one on a machine that is bound to none.
        for written in [
            "6:wan+52:54:00:00:00:06~pci=early",
            "6:wan+pci-0000:00:06.0=early",
            "6:wan=early",
        ] {
            let absent = read(written).expect("an attachment");
            assert_eq!(
                assessed(&absent, &context, &tables),
                Assessed::Absent(absent.sockets.iter().map(ToString::to_string).collect()),
                "{written}"
            );
        }
        assert!(!Assessed::Absent(Vec::new()).faults_the_version());
        assert!(!Assessed::Protected(3).faults_the_version());
        assert!(Assessed::Unmade(Vec::new()).faults_the_version());
    }

    /// Verifies: REQ-FIREWALL-220. Technique: decision-table, partition. Oracle: specification.
    ///
    /// The classes of a bond's cards -- one here, one by its address and
    /// one by its slot not -- with two networks on the bond, and networks
    /// on no bond or on a bond not here: decision 0086, *A card of a bond*,
    /// and Q-499, a card missing a fault of the hardware, said once and no
    /// failed boot.
    #[test]
    fn a_card_of_a_bond_that_is_not_here_is_said_once_as_the_hardware_s_fault() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        // `guests`, a VLAN on the bond, at 8: judged on the bond's card.
        let guests = context.interfaces.join("guests");
        std::fs::create_dir(&guests).expect("an interface");
        std::fs::write(guests.join("ifindex"), "8\n").expect("its index");
        std::fs::write(guests.join("iflink"), "4\n").expect("its link");
        std::fs::create_dir_all(context.protected.join("guests")).expect("a directory");
        statement::state(&context.protected, "guests", 4).expect("stated");
        let mut kernel = protecting();
        kernel.entries.insert([5, 20], [1, 8]);
        let (code, journal) = ran(
            &[
                "3:trunk+52:54:00:00:00:01~pci+52:54:00:00:00:02~pci+pci-0000:00:06.0=early",
                "8:guests/20+52:54:00:00:00:01~pci+52:54:00:00:00:02~pci+pci-0000:00:06.0=early",
            ],
            &context,
            &mut kernel,
        );
        // No fault of the version: the bond's networks are protected on the
        // card that is here.
        assert_eq!(code, 0, "{journal:?}");
        assert!(
            texts(&journal, &NETWORK_PROTECTED, Priority::Info)
                .contains(&"the ingress program protects guests on the port 4".to_owned()),
            "{journal:?}"
        );
        // Each card that is not here said once, critically, for the two
        // networks on the bond; the card that is here, never.
        let absent = texts(&journal, &CARD_ABSENT, Priority::Critical);
        for socket in ["52:54:00:00:00:02", "pci-0000:00:06.0"] {
            let said = format!(
                "the card {socket}, which the machine's binding gives the bond trunk, is not \
                 here: a fault of the machine's hardware or its wiring"
            );
            assert_eq!(
                absent.iter().filter(|text| text.starts_with(&said)).count(),
                1,
                "{socket}: {journal:?}"
            );
        }
        assert_eq!(absent.len(), 2, "{journal:?}");
        // A network on no bond, or on a bond that is not here, says no card.
        let (code, journal) = ran(
            &[
                "1:lan+pci-0000:00:03.0=early",
                "6:wan+52:54:00:00:00:06~pci=early",
            ],
            &context,
            &mut protecting(),
        );
        assert_eq!(code, 0, "{journal:?}");
        assert!(journal.of(&CARD_ABSENT).is_empty(), "{journal:?}");
    }

    #[test]
    fn the_assessment_fails_for_the_version_s_faults_alone_and_says_each() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        let (code, journal) = ran(
            &[
                "1:lan+pci-0000:00:03.0=early",
                "6:wan+52:54:00:00:00:06~pci=early",
                "7:dmz=early",
            ],
            &context,
            &mut protecting(),
        );
        assert_eq!(code, 0, "{journal:?}");
        assert_eq!(
            journal.said(),
            [
                "network-protected-at-boot",
                "network-absent",
                "network-absent"
            ]
        );
        let protected = texts(&journal, &NETWORK_PROTECTED, Priority::Info);
        assert!(
            protected[0].ends_with(" lan on the port 3"),
            "{protected:?}"
        );
        // Each absent network said by its interface first, with the sockets
        // it was looked for by.
        let absent = texts(&journal, &NETWORK_ABSENT, Priority::Critical);
        assert!(absent[0].starts_with("wan: "), "{absent:?}");
        assert!(absent[0].ends_with(" (52:54:00:00:00:06)"), "{absent:?}");
        assert!(absent[1].starts_with("dmz: "), "{absent:?}");
        assert!(!absent[1].contains('('), "{absent:?}");
        // On the program's stream, as journald keeps it, the entry begins
        // with what a claim finds it by.
        let mut stream = Vec::new();
        run(
            &invoked(&["6:wan+52:54:00:00:00:06~pci=early"]),
            &context,
            (&mut protecting(), Duration::ZERO),
            &mut stream,
        );
        let stream = String::from_utf8(stream).expect("text");
        assert!(
            stream.starts_with(&format!("<2>{}", missing("wan"))),
            "{stream}"
        );
        let (code, journal) = ran(
            &["5:guests/20+52:54:00:00:00:09~pci=early", "1:lan=early"],
            &context,
            &mut Stand {
                refuses: true,
                ..Stand::default()
            },
        );
        assert_eq!(code, 1, "{journal:?}");
        assert_eq!(
            journal.said(),
            [
                "network-unmade",
                "network-unprotected",
                "ingress-assessment-failed"
            ]
        );
        let unmade = texts(&journal, &NETWORK_UNMADE, Priority::Error);
        assert!(unmade[0].starts_with("guests "), "{unmade:?}");
        assert!(unmade[0].contains(" 52:54:00:00:00:09 "), "{unmade:?}");
        let unprotected = texts(&journal, &NETWORK_UNPROTECTED, Priority::Error);
        // The reason assessed, whose words `assessed` is held to above.
        assert!(unprotected[0].contains(" lan, "), "{unprotected:?}");
        assert!(unprotected[0].ends_with(": no pins"), "{unprotected:?}");
        let failed = texts(&journal, &INGRESS_ASSESSMENT_FAILED, Priority::Error);
        assert!(failed[0].contains(" guests, lan "), "{failed:?}");
    }

    /// The kernel's list of packet sockets, as packet(7) says it: one on
    /// each of `bound`, interface and owner.
    fn sockets(context: &Context, bound: &[(u32, u32)]) {
        let listed: String = std::iter::once(
            "sk               RefCnt Type Proto  Iface R Rmem   User   Inode\n".to_owned(),
        )
        .chain(bound.iter().map(|(at, user)| {
            format!("ffff8a0b4c1d2e00 3      3    0003   {at}     1 0      {user}  4711\n")
        }))
        .collect();
        std::fs::write(&context.packets, listed).expect("the sockets");
    }

    #[test]
    fn a_network_kea_serves_is_served_where_its_kea_holds_a_socket_on_its_interface() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        let kea = std::fs::metadata(&context.kea).expect("Kea's state").uid();
        // Kea's on voice's interface, another's on lan's.
        sockets(&context, &[(7, kea), (3, kea + 1)]);
        assert!(kea_serves(&context, "voice").expect("read"));
        assert!(!kea_serves(&context, "lan").expect("read"));
        assert!(!kea_serves(&context, "wan").expect("read"), "not there");
        std::fs::write(&context.packets, "header\nshort line\n").expect("written");
        assert!(!kea_serves(&context, "voice").expect("read"));
        std::fs::remove_file(&context.packets).expect("removed");
        assert!(kea_serves(&context, "voice").is_err());
        // One whose Kea holds none fails the boot; one the program limits
        // no DHCP on is no Kea's.
        sockets(&context, &[(7, kea)]);
        let (code, journal) = ran(
            &[
                "1:lan=early,dhcp@192.168.10.0",
                "2:voice/30=early,dhcp@192.168.30.0",
                "3:trunk=early",
            ],
            &context,
            &mut protecting(),
        );
        assert_eq!(code, 1, "{journal:?}");
        assert_eq!(
            journal.said(),
            [
                "network-unserved",
                "network-protected-at-boot",
                "network-protected-at-boot",
                "ingress-assessment-failed"
            ]
        );
        let unserved = texts(&journal, &NETWORK_UNSERVED, Priority::Error);
        assert!(unserved[0].contains(" lan on the port 3,"), "{unserved:?}");
        assert!(unserved[0].ends_with(" within 0 s"), "{unserved:?}");
        let protected = texts(&journal, &NETWORK_PROTECTED, Priority::Info);
        assert!(
            protected[0].ends_with(" voice on the port 3"),
            "{protected:?}"
        );
        assert!(
            protected[1].ends_with(" trunk on the port 4"),
            "{protected:?}"
        );
        let failed = texts(&journal, &INGRESS_ASSESSMENT_FAILED, Priority::Error);
        assert!(failed[0].contains(" lan "), "{failed:?}");
        assert!(Assessed::Unserved(3).faults_the_version());
    }

    #[test]
    fn a_kea_is_waited_for_within_the_patience() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        let kea = std::fs::metadata(&context.kea).expect("Kea's state").uid();
        sockets(&context, &[]);
        let packets = context.packets.clone();
        let late = std::thread::spawn(move || {
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): Kea's socket is made late, after the first look \
                          found none; the event it should wait on instead: the assessment's first read \
                          of the list of packet sockets, which inotify's IN_CLOSE_NOWRITE says"
            )]
            std::thread::sleep(Duration::from_millis(300));
            std::fs::write(
                &packets,
                format!("header\nffff8a0b4c1d2e00 3 3 0003 3 1 0 {kea} 4711\n"),
            )
            .expect("the socket");
        });
        let mut journal = Vec::new();
        let code = run(
            &invoked(&["1:lan=early,dhcp@192.168.10.0"]),
            &context,
            (
                &mut protecting(),
                atomos_testkit::timeout::Timeout::Answer.duration(),
            ),
            &mut journal,
        );
        late.join().expect("written");
        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&journal));
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- one network twice,
    /// which the tree reads, and none, which only a hand-made invocation
    /// is. Oracle: specification (the coordinator's ruling of 2026-12-27:
    /// a network the units name twice is a failed run, said in one
    /// sentence at error; none is the usage status).
    #[test]
    fn an_assessment_asked_wrongly_is_refused() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        let (code, journal) = ran(
            &["1:lan=early", "1:voice=early"],
            &context,
            &mut protecting(),
        );
        assert_eq!(code, 1);
        assert_eq!(
            texts(&journal, &INGRESS_ASKED_WRONGLY, Priority::Error),
            ["the units of this build name `1:voice=early` twice"]
        );
        assert_eq!(journal.entries.len(), 1, "{journal:?}");
        let none = Invocation {
            path: vec![COMMAND_LINE.root, &crate::command_line::ASSESS],
            given: Vec::new(),
            operands: Vec::new(),
            assigned: Vec::new(),
        };
        let mut journal = Recording::default();
        let code = run(
            &none,
            &context,
            (&mut protecting(), Duration::ZERO),
            &mut journal,
        );
        assert_eq!(code, 2);
        assert_eq!(
            texts(&journal, &INGRESS_ASKED_WRONGLY, Priority::Error).len(),
            1,
            "{journal:?}"
        );
        // What a stand-in of the kernel refuses an assessment.
        let mut stand = Stand::default();
        assert!(stand.load(b"").is_err());
        assert!(stand.unload().is_err());
        assert!(stand.enter([1, 0], [1, 1]).is_err());
        assert!(stand.remove([1, 0]).is_err());
        assert!(stand.link(1).is_err());
        assert!(stand.unlink(1).is_err());
    }
}
