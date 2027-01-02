// SPDX-License-Identifier: Apache-2.0

//! The ingress program's command line, one command for each of its units'
//! runs: `load`, `unload`, `attach ATTACHMENT [carded]`, `detach ATTACHMENT
//! [carded]`, `attach-card CARD ATTACHMENT...`, `detach-card CARD
//! ATTACHMENT...`, `clients ATTACHMENT...` and `assess ATTACHMENT...`, read
//! by its tree in `atomos-arguments`' model before anything starts (the
//! owner, 2026-12-23, D-20261223-0659-4), so that `--help` and `--version`
//! are answered as every program of atomos answers them and any other
//! command line is refused in GNU's words with the usage status. Each
//! attachment is read where it stands, by the one reader of the syntax the
//! units write it in ([`atomos_ingress_definition::attachment::read`]); one
//! that does not read is refused, saying why. What the tree cannot see --
//! one network named twice, a card the networks given do not arrive on --
//! is no fault of the usage: the networks and the cards are written by the
//! build, never typed by a person, and the run fails, saying so
//! ([`crate::program::unrun`]). The units are written by the build
//! (`atomos_ingress_definition::units`).

use std::ffi::OsStr;

use atomos_arguments::{
    Argument, Arity, Choice, Command, Exit, FAILURE, FromArgument, Kind, Operand, Program, SUCCESS,
    USAGE, Unreadable,
};
use atomos_error::said;
use atomos_ingress_definition::attachment::{Attachment, Protection, read};
use atomos_ingress_definition::units::{CARDED, NO_CARD_YET};

/// The ingress program's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &CARD_EXITS,
};

/// What a run ends with: done; not done, said -- units that name one
/// network twice among them; or its command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// A card's run found no card at its socket yet ([`NO_CARD_YET`]): its unit
/// starts it again as the card appears.
static NO_CARD: Exit = Exit {
    status: NO_CARD_YET,
    meaning: "no card yet: no card is the socket the card's name says; its unit waits for it",
};

/// What a card's run ends with, and every status the program ends with.
static CARD_EXITS: [&Exit; 4] = [&SUCCESS, &FAILURE, &USAGE, &NO_CARD];

/// The place of the attachment, or of the first of several, among the
/// operands of a network's command: `attach`, `detach`, `clients` and
/// `assess`.
pub const ATTACHMENTS: usize = 0;

/// The place of the card's name among a card's command's operands.
pub const CARD: usize = 0;

/// The place of the first attachment among a card's command's operands.
pub const CARD_ATTACHMENTS: usize = 1;

/// The place of [`Carded`] among `attach`'s and `detach`'s operands.
pub const CARDED_PLACE: usize = 1;

/// The help of an attachment's syntax, which every command that takes one
/// says: in two pieces a help's line holds beside its column, one word as
/// written.
const SYNTAX: &str = "a network the program protects, as its unit writes it, one word: \
                      NUMBER:INTERFACE[/VLAN][+SOCKET]... followed by =PROTECTION,...[@SUBNET]";

/// The word that tells a network's run that its bond's cards have units of
/// their own ([`CARDED`]): what they judge is theirs to keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Carded;

/// [`CARDED`], its one word.
impl Choice for Carded {
    const NAMES: &'static [&'static [&'static str]] = &[&[CARDED]];
    const VALUES: &'static [Self] = &[Self];
}

/// A network's operands: its attachment, and [`CARDED`] where its bond's
/// cards have units of their own.
static NETWORK: [Operand; 2] = [
    Operand::new(
        Argument::new("ATTACHMENT", Kind::Text).read_as::<Written>(),
        Arity::One,
        SYNTAX,
    ),
    Operand::new(
        Argument::choice::<Carded>("CARDED"),
        Arity::Optional,
        "carded: the bond's cards have units of their own, which keep what they judge",
    ),
];

/// A card's operands: its name, and the attachments of every network on
/// its bond.
static ON_A_CARD: [Operand; 2] = [
    Operand::new(
        Argument::new("CARD", Kind::Text),
        Arity::One,
        "the card, by its name as its unit is given it: the first network on it, a -, and \
         its number among that network's sockets (bond-2)",
    ),
    Operand::new(
        Argument::new("ATTACHMENT", Kind::Text).read_as::<Written>(),
        Arity::Some,
        SYNTAX,
    ),
];

/// `load`: the program loaded and pinned.
pub static LOAD: Command = Command {
    description: "Reads the program from the verified system, loads it -- the kernel's \
                  verifier its first judge --, writes its budgets and pins it and its maps; \
                  what an earlier run left pinned is taken away first. Its unit, \
                  atomos-ingress.service, starts it.",
    exits: &EXITS,
    ..Command::named("load", "Load and pin the ingress program")
};

/// `unload`: every pin taken away.
pub static UNLOAD: Command = Command {
    description: "Takes every pin away, and with the links' pins the program off every port, \
                  as atomos-ingress.service stops.",
    exits: &EXITS,
    ..Command::named("unload", "Take the ingress program away")
};

/// `attach ATTACHMENT [carded]`: a network entered and its port linked.
pub static ATTACH: Command = Command {
    description: "Enters the network in the program's table for where its frames arrive -- \
                  its port, and on a bond each of the bond's cards -- and links the program \
                  on each where none runs it yet, then states that the program protects the \
                  network. Told carded, it leaves what the cards' own units keep. The \
                  network's instance of atomos-ingress@.service starts it.",
    operands: &NETWORK,
    exits: &EXITS,
    ..Command::named("attach", "Protect a network")
};

/// `detach ATTACHMENT [carded]`: a network's statement, entries and links
/// taken away.
pub static DETACH: Command = Command {
    description: "Takes the network's statement away, then its entries -- but the ones its \
                  cards' units keep, told carded -- then each link no network needs any \
                  more, as the network's instance stops.",
    operands: &NETWORK,
    exits: &EXITS,
    ..Command::named("detach", "Stop protecting a network")
};

/// `attach-card CARD ATTACHMENT...`: every network on a bond entered for
/// one of its cards, and the card linked.
pub static ATTACH_CARD: Command = Command {
    description: "Enters every network on the bond in the program's table for the card -- \
                  its index, and each network's VLAN -- and links the program on it where \
                  none runs it yet; what a card that went left is taken away with it. The \
                  card's instance of atomos-ingress-card@.service starts it as the card \
                  appears, and ends 75 where no card is its socket yet.",
    operands: &ON_A_CARD,
    exits: &CARD_EXITS,
    ..Command::named("attach-card", "Protect the networks of a bond on one card")
};

/// `detach-card CARD ATTACHMENT...`: the networks' entries for a card taken
/// away.
pub static DETACH_CARD: Command = Command {
    description: "Takes the networks' entries for the card, or for a card that went, away, \
                  and each link no network needs any more, as the card's instance stops.",
    operands: &ON_A_CARD,
    exits: &CARD_EXITS,
    ..Command::named(
        "detach-card",
        "Stop protecting the networks of a bond on one card",
    )
};

/// `clients ATTACHMENT...`: the clients that hold a lease told to the
/// program, for ever.
pub static CLIENTS: Command = Command {
    description: "Writes the clients that hold one of Kea's leases on the networks named \
                  into the program's table, again whenever Kea writes its leases, and tells \
                  systemd once the table is whole; it ends only where it cannot wait. Each \
                  network limits DHCP, and is named once. atomos-ingress-clients.service \
                  starts it.",
    operands: &[Operand::new(
        Argument::new("ATTACHMENT", Kind::Text).read_as::<LimitingDhcp>(),
        Arity::Some,
        SYNTAX,
    )],
    exits: &[&FAILURE, &USAGE],
    ..Command::named("clients", "Tell the program the clients that hold a lease")
};

/// `assess ATTACHMENT...`: the boot's assessment of what the program
/// protects.
pub static ASSESS: Command = Command {
    description: "Assesses at boot whether the program protects each network named, each \
                  named once, and tells a fault of the version from one of the machine's \
                  hardware or its wiring.",
    operands: &[Operand::new(
        Argument::new("ATTACHMENT", Kind::Text).read_as::<Written>(),
        Arity::Some,
        SYNTAX,
    )],
    exits: &EXITS,
    ..Command::named("assess", "Assess what the program protects")
};

/// The program.
static ROOT: Command = Command {
    description: "Loads the XDP ingress program in front of the network stack (decision \
                  0086), attaches it to each network's port and each card of a bond, tells \
                  it the clients that hold a lease, and assesses at boot what it protects -- \
                  each a run its own unit starts. What it says goes to the journal.",
    commands: &[
        &LOAD,
        &UNLOAD,
        &ATTACH,
        &DETACH,
        &ATTACH_CARD,
        &DETACH_CARD,
        &CLIENTS,
        &ASSESS,
    ],
    exits: &CARD_EXITS,
    ..Command::named("atomos-ingress", "Load and attach the XDP ingress program")
};

/// An attachment as its unit writes it, read where it stands by the one
/// reader of its syntax, what is wrong with one said as that reader says
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written(pub Attachment);

impl FromArgument for Written {
    const KIND: Kind = Kind::Text;

    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        let text = word
            .to_str()
            .ok_or_else(|| Unreadable::because("not UTF-8"))?;
        read(text)
            .map(Self)
            .map_err(|error| Unreadable::because(said(&error)))
    }
}

/// An attachment that limits DHCP: the one kind `clients` tells clients
/// for, a network's clients being those of its Kea's leases.
#[derive(Debug)]
struct LimitingDhcp;

impl FromArgument for LimitingDhcp {
    const KIND: Kind = Kind::Text;

    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        let Written(attachment) = Written::from_argument(word)?;
        if attachment.protections.contains(&Protection::Dhcp) {
            Ok(Self)
        } else {
            Err(Unreadable::because(
                "it limits no DHCP, and so knows no clients",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_arguments::{Command, faults};
    use atomos_ingress_definition::attachment::read;
    use atomos_testkit::command_line::started;

    use super::{
        ASSESS, ATTACH, ATTACH_CARD, ATTACHMENTS, CARD, CARD_ATTACHMENTS, CARDED_PLACE, CLIENTS,
        COMMAND_LINE, Carded, DETACH, DETACH_CARD, LOAD, UNLOAD, Written,
    };

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// The attachments `written`, each read as its unit writes it.
    fn read_all(written: &[&str]) -> Vec<Written> {
        written
            .iter()
            .map(|written| Written(read(written).unwrap_or_else(|why| panic!("{why}"))))
            .collect()
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each command with the
    /// attachments its unit names, a network's told carded and not, a
    /// card's with its name. Oracle: specification (decision 0086's units;
    /// the attachment's syntax, read as `attachment::read` reads it).
    #[test]
    fn each_command_is_read_with_its_attachments() {
        let lan = "1:lan/10+a4:bb:6d:00:1f:01=early,dhcp,storm@192.168.10.0";
        let uplink = "2:uplink=early";
        let bond = "3:bond+52:54:00:00:00:01+52:54:00:00:00:02=early";
        let cases: [(&[&str], &Command, &[&str], bool); 9] = [
            (&["load"], &LOAD, &[], false),
            (&["unload"], &UNLOAD, &[], false),
            (&["attach", lan], &ATTACH, &[lan], false),
            (&["attach", bond, "carded"], &ATTACH, &[bond], true),
            (&["detach", uplink], &DETACH, &[uplink], false),
            (&["detach", bond, "carded"], &DETACH, &[bond], true),
            (&["clients", lan], &CLIENTS, &[lan], false),
            (&["assess", lan, uplink], &ASSESS, &[lan, uplink], false),
            (&["assess", "--", uplink], &ASSESS, &[uplink], false),
        ];
        for (words, command, attachments, carded) in cases {
            let invocation = started(&COMMAND_LINE, words).unwrap_or_else(|why| panic!("{why}"));
            assert!(std::ptr::eq(invocation.command(), command), "{words:?}");
            assert_eq!(
                invocation.operand::<Written>(ATTACHMENTS),
                Ok(read_all(attachments)),
                "{words:?}"
            );
            assert_eq!(
                invocation
                    .operand::<Carded>(CARDED_PLACE)
                    .map(|given| !given.is_empty()),
                Ok(carded),
                "{words:?}"
            );
        }
        for (verb, command) in [("attach-card", &ATTACH_CARD), ("detach-card", &DETACH_CARD)] {
            let invocation = started(&COMMAND_LINE, &[verb, "bond-2", bond, lan])
                .unwrap_or_else(|why| panic!("{why}"));
            assert!(std::ptr::eq(invocation.command(), command), "{verb}");
            assert_eq!(
                invocation.operand::<String>(CARD),
                Ok(vec!["bond-2".to_owned()])
            );
            assert_eq!(
                invocation.operand::<Written>(CARD_ATTACHMENTS),
                Ok(read_all(&[bond, lan]))
            );
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each way the old
    /// readers refused: no command, an unknown one, an operand to `load`,
    /// a missing attachment, two to `attach`, a word after one that is not
    /// `carded`, `carded` twice, one that does not read, one of no DHCP to
    /// `clients`, a card's run without its card or its networks. Oracle:
    /// specification (GNU's refusals; the attachment's reader's words).
    #[test]
    fn a_command_line_it_does_not_take_is_refused_in_gnu_s_words() {
        let bonded = "3:bond+52:54:00:00:00:02=early";
        for (words, refusal) in [
            (&[][..], "missing command".to_owned()),
            (&["census"][..], "unknown command 'census'".to_owned()),
            (&["load", "now"][..], "extra operand 'now'".to_owned()),
            (&["attach"][..], "missing attachment operand".to_owned()),
            (&["detach"][..], "missing attachment operand".to_owned()),
            (&["assess"][..], "missing attachment operand".to_owned()),
            (&["attach-card"][..], "missing card operand".to_owned()),
            (
                &["detach-card", "bond-2"][..],
                "missing attachment operand".to_owned(),
            ),
            (
                &["attach", bonded, "carded", "carded"][..],
                "extra operand 'carded'".to_owned(),
            ),
            (
                &["attach", "lan=early"][..],
                "invalid attachment 'lan=early': `lan=early` is no attachment: \
                 it is written <number>:<interface>=<protection>,..."
                    .to_owned(),
            ),
            (
                &["clients", "2:uplink=early"][..],
                "invalid attachment '2:uplink=early': it limits no DHCP, and so \
                 knows no clients"
                    .to_owned(),
            ),
        ] {
            assert_eq!(
                started(&COMMAND_LINE, words)
                    .map_err(|why| why.to_string())
                    .err(),
                Some(format!(
                    "atomos-ingress {words:?} is refused by its tree: {refusal}"
                ))
            );
        }
        // A word after the attachment that is not `carded`, and an
        // attachment that does not read, carded or not, or on a card.
        for (words, refusal) in [
            (
                vec!["attach", bonded, "nonsense"],
                "invalid carded 'nonsense'",
            ),
            (
                vec!["detach", bonded, "52:54:00:00:00:02"],
                "invalid carded '52:54:00:00:00:02'",
            ),
            (
                vec!["detach", bonded, "carded", "nonsense"],
                "extra operand 'nonsense'",
            ),
            (
                vec!["attach", "bond=early", "carded"],
                "invalid attachment 'bond=early'",
            ),
            (
                vec!["attach-card", "bond-2", "bond=early"],
                "invalid attachment 'bond=early'",
            ),
        ] {
            let refused = started(&COMMAND_LINE, &words)
                .map_err(|why| why.to_string())
                .err()
                .unwrap_or_else(|| panic!("{words:?} is read"));
            assert!(refused.contains(refusal), "{words:?}: {refused}");
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition (every start line the
    /// modules write of it, read in their golden copies, and the files
    /// that hold them). Oracle: specification (the tree, by which the
    /// program reads its words).
    #[test]
    fn every_start_line_the_modules_write_is_read_by_the_tree() {
        let read = atomos_testkit::command_line::unread_shipped(
            &COMMAND_LINE,
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        );
        assert_eq!(read.unread, Vec::<String>::new());
        assert_eq!(
            read.places,
            [
                "/etc/systemd/system/atomos-ingress-assessment.service",
                "/etc/systemd/system/atomos-ingress-clients.service",
                "/etc/systemd/system/atomos-ingress.service",
                "/etc/systemd/system/atomos-ingress@.service"
            ]
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- every start of the program
    /// another crate's tests hold (a breaker's drop-in), each crate's golden
    /// read where it lies. Oracle: specification (the tree).
    #[test]
    fn every_start_another_crate_holds_is_read_by_the_tree() {
        let held = atomos_testkit::command_line::unread_held(
            &COMMAND_LINE,
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        );
        assert_eq!(held.unread, Vec::<String>::new());
        assert_eq!(held.places, ["atomos-config/flood", "atomos-config/tagged"]);
    }
}
