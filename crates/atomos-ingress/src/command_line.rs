// SPDX-License-Identifier: Apache-2.0

//! The ingress program's command line, one command for each of its units'
//! runs: `load`, `unload`, `attach ATTACHMENT`, `detach ATTACHMENT`,
//! `clients ATTACHMENT...` and `assess ATTACHMENT...`, read by its tree in
//! `atomos-arguments`' model before anything starts (the owner, 2026-12-23,
//! D-20261223-0659-4), so that `--help` and `--version` are answered as
//! every program of atomos answers them and any other command line is
//! refused in GNU's words with the usage status. Each attachment is read
//! where it stands, by the one reader of the syntax the units write it in
//! ([`crate::xdp::read`]); one that does not read is refused, saying why.
//! One network named twice is no fault of the usage: the networks are
//! written by the build, never typed by a person, and the run fails,
//! saying that the units name it twice ([`crate::program::unrun`]).
//! The units are written by the build (`atomos_modules::ingress::units`).

use std::ffi::OsStr;

use atomos_arguments::{
    Argument, Arity, Command, Exit, FAILURE, FromArgument, Kind, Operand, Program, SUCCESS, USAGE,
    Unreadable,
};
use atomos_error::said;

use crate::xdp::{Attachment, Protection, read};

/// The ingress program's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What a run ends with: done; not done, said -- units that name one
/// network twice among them; or its command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The place of the attachment, or of the first of several, among a
/// command's operands.
pub const ATTACHMENTS: usize = 0;

/// The help of an attachment's syntax, which every command that takes one
/// says.
const SYNTAX: &str = "a network the program protects, as its unit writes it: \
                      NUMBER:INTERFACE[/VLAN][+SOCKET]...=PROTECTION,...[@SUBNET]";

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

/// `attach ATTACHMENT`: a network entered and its port linked.
pub static ATTACH: Command = Command {
    description: "Enters the network in the program's table for where its frames arrive and \
                  links the program on each port where none runs it yet, then states that \
                  the program protects the network. The network's instance of \
                  atomos-ingress@.service starts it.",
    operands: &[Operand::new(
        Argument::new("ATTACHMENT", Kind::Text).read_as::<Attachment>(),
        Arity::One,
        SYNTAX,
    )],
    exits: &EXITS,
    ..Command::named("attach", "Protect a network")
};

/// `detach ATTACHMENT`: a network's statement, entries and links taken
/// away.
pub static DETACH: Command = Command {
    description: "Takes the network's statement away, then its entries, then each link no \
                  network needs any more, as the network's instance stops.",
    operands: &[Operand::new(
        Argument::new("ATTACHMENT", Kind::Text).read_as::<Attachment>(),
        Arity::One,
        SYNTAX,
    )],
    exits: &EXITS,
    ..Command::named("detach", "Stop protecting a network")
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
        Argument::new("ATTACHMENT", Kind::Text).read_as::<Attachment>(),
        Arity::Some,
        SYNTAX,
    )],
    exits: &EXITS,
    ..Command::named("assess", "Assess what the program protects")
};

/// The program.
static ROOT: Command = Command {
    description: "Loads the XDP ingress program in front of the network stack (decision \
                  0086), attaches it to each network's port, tells it the clients that hold \
                  a lease, and assesses at boot what it protects -- each a run its own unit \
                  starts. What it says goes to the journal.",
    commands: &[&LOAD, &UNLOAD, &ATTACH, &DETACH, &CLIENTS, &ASSESS],
    exits: &EXITS,
    ..Command::named("atomos-ingress", "Load and attach the XDP ingress program")
};

/// An attachment is read where it stands by the one reader of its syntax,
/// what is wrong with one said as that reader says it.
impl FromArgument for Attachment {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        let text = word
            .to_str()
            .ok_or_else(|| Unreadable::because("not UTF-8"))?;
        read(text).map_err(|error| Unreadable::because(said(&error)))
    }
}

/// An attachment that limits DHCP: the one kind `clients` tells clients
/// for, a network's clients being those of its Kea's leases.
#[derive(Debug)]
struct LimitingDhcp;

impl FromArgument for LimitingDhcp {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        let attachment = Attachment::from_argument(word)?;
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
    use atomos_testkit::command_line::started;

    use super::{ASSESS, ATTACH, ATTACHMENTS, CLIENTS, COMMAND_LINE, DETACH, LOAD, UNLOAD};
    use crate::xdp::{Attachment, read};

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each command with the
    /// attachments its unit names. Oracle: specification (decision 0086's
    /// units; the attachment's syntax, read as `xdp::read` reads it).
    #[test]
    fn each_command_is_read_with_its_attachments() {
        let lan = "1:lan/10+a4:bb:6d:00:1f:01=early,dhcp,storm@192.168.10.0";
        let uplink = "2:uplink=early";
        let cases: [(&[&str], &Command, &[&str]); 7] = [
            (&["load"], &LOAD, &[]),
            (&["unload"], &UNLOAD, &[]),
            (&["attach", lan], &ATTACH, &[lan]),
            (&["detach", uplink], &DETACH, &[uplink]),
            (&["clients", lan], &CLIENTS, &[lan]),
            (&["assess", lan, uplink], &ASSESS, &[lan, uplink]),
            (&["assess", "--", uplink], &ASSESS, &[uplink]),
        ];
        for (words, command, attachments) in cases {
            let invocation = started(&COMMAND_LINE, words).unwrap_or_else(|why| panic!("{why}"));
            assert!(std::ptr::eq(invocation.command(), command), "{words:?}");
            let expected: Vec<Attachment> = attachments
                .iter()
                .map(|written| read(written).unwrap_or_else(|why| panic!("{why}")))
                .collect();
            assert_eq!(invocation.operand::<Attachment>(ATTACHMENTS), Ok(expected));
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each way the old
    /// readers refused: no command, an unknown one, an operand to `load`,
    /// a missing attachment, two to `attach`, one that does not read, and
    /// one of no DHCP to `clients`. Oracle: specification (GNU's
    /// refusals; the attachment's reader's words).
    #[test]
    fn a_command_line_it_does_not_take_is_refused_in_gnu_s_words() {
        for (words, refusal) in [
            (&[][..], "missing command".to_owned()),
            (&["census"][..], "unknown command 'census'".to_owned()),
            (&["load", "now"][..], "extra operand 'now'".to_owned()),
            (&["attach"][..], "missing attachment operand".to_owned()),
            (&["assess"][..], "missing attachment operand".to_owned()),
            (
                &["attach", "1:a=early", "2:b=early"][..],
                "extra operand '2:b=early'".to_owned(),
            ),
            (
                &["attach", "lan=early"][..],
                "invalid argument 'lan=early' for 'ATTACHMENT': `lan=early` is no attachment: \
                 it is written <number>:<interface>=<protection>,..."
                    .to_owned(),
            ),
            (
                &["clients", "2:uplink=early"][..],
                "invalid argument '2:uplink=early' for 'ATTACHMENT': it limits no DHCP, and so \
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
    }
}
