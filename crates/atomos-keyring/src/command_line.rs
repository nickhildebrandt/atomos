// SPDX-License-Identifier: Apache-2.0

//! The keyring's command line, read by its tree in `atomos-arguments`'
//! model before anything starts (the owner, 2026-12-23,
//! D-20261223-0659-4), so that `--help` and `--version` are answered as
//! every program of atomos answers them and any other word is refused in
//! GNU's words with the usage status -- where a wrong word once ended as a
//! vault that does not open:
//!
//! - `atomos-keyring tpm|passphrase|hypervisor [RUNTIME]`: the keyring
//!   itself, the vault opened the way its command names, and the runtime
//!   vault in `RUNTIME` where the machine keeps one -- as its unit starts
//!   it;
//! - `atomos-keyring early WAY SEALED`: the early unit (Q-399);
//! - `atomos-keyring keep ENTRY FILE`: what a unit runs to hand a file over
//!   (decision 0033).
//!
//! [`role`] reads an invocation of the tree as the [`Role`] the program
//! runs.

use std::path::PathBuf;

use atomos_arguments::{
    Argument, Arity, Choice, Command, Exit, FAILURE, Invocation, Kind, Operand, Program, SUCCESS,
    USAGE,
};

/// The keyring's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// Every status the program ends with.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Opens the machine's vault, holds it open and answers from it: NetworkManager's \
                  secrets, systemd's credentials, what units hand it to keep. Its units start \
                  it; what it says goes to the journal and, where the vault does not open, to \
                  the console, and the machine stops.",
    commands: &[&TPM, &PASSPHRASE, &HYPERVISOR, &EARLY, &KEEP],
    exits: &EXITS,
    ..Command::named("atomos-keyring", "Hold the machine's vault open")
};

/// The runtime vault's directory, which every way of opening takes.
static RUNTIME: [Operand; 1] = [Operand::new(
    Argument::new("RUNTIME", Kind::Path),
    Arity::Optional,
    "the runtime vault's directory on the first pool, where the machine keeps one",
)];

/// What the keyring itself ends with: only failed -- the vault did not
/// open, or what it answers broke -- or refused.
static HOLDS: [&Exit; 2] = [&FAILURE, &USAGE];

/// `tpm [RUNTIME]`.
pub static TPM: Command = Command {
    description: "Opens the vault with the passphrase its TPM keeps, which a unit of its own \
                  opened before sysinit.target (decision 0258), and holds it open.",
    operands: &RUNTIME,
    exits: &HOLDS,
    ..Command::named("tpm", "Open the vault by its TPM and hold it")
};

/// `passphrase [RUNTIME]`.
pub static PASSPHRASE: Command = Command {
    description: "Opens the vault with a passphrase asked through systemd's password agents, \
                  asked again while it is wrong, and holds it open.",
    operands: &RUNTIME,
    exits: &HOLDS,
    ..Command::named("passphrase", "Open the vault by a passphrase and hold it")
};

/// `hypervisor [RUNTIME]`.
pub static HYPERVISOR: Command = Command {
    description: "Opens the vault with the credential a virtual machine's hypervisor passes \
                  (Q-123), and holds it open.",
    operands: &RUNTIME,
    exits: &HOLDS,
    ..Command::named(
        "hypervisor",
        "Open the vault by the hypervisor's credential and hold it",
    )
};

/// `early WAY SEALED`.
pub static EARLY: Command = Command {
    description: "Opens the early key the first pool keeps sealed with the vault's passphrase, \
                  taken the way the vault's is, or makes it on the pool's first start, and \
                  gives it to the unit that loads it (Q-399, Q-370).",
    operands: &[
        Operand::new(
            Argument::choice::<Way>("WAY"),
            Arity::One,
            "how the vault's passphrase is taken: tpm, passphrase or hypervisor",
        ),
        Operand::new(
            Argument::new("SEALED", Kind::Path),
            Arity::One,
            "the file the pool's sealed early key is read from",
        ),
    ],
    exits: &EXITS,
    ..Command::named("early", "Open the first pool's early key")
};

/// `keep ENTRY FILE`.
pub static KEEP: Command = Command {
    description: "Hands the file to the keyring to keep as the entry, and takes it -- and its \
                  public half beside it -- from where it was once it is kept (decision 0033).",
    operands: &[
        Operand::new(
            Argument::new("ENTRY", Kind::Text).read_as::<String>(),
            Arity::One,
            "the entry of the runtime vault it is kept as",
        ),
        Operand::new(
            Argument::new("FILE", Kind::Path),
            Arity::One,
            "the file handed over",
        ),
    ],
    exits: &EXITS,
    ..Command::named("keep", "Hand a file to the keyring to keep")
};

/// How the vault's passphrase is taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// The passphrase the TPM keeps (decision 0258).
    Tpm,
    /// A passphrase a person types.
    Passphrase,
    /// The credential the hypervisor passes (Q-123).
    Hypervisor,
}

/// The ways by their words, each its command's name.
impl Choice for Way {
    const NAMES: &'static [&'static [&'static str]] = &[&["tpm"], &["passphrase"], &["hypervisor"]];
    const VALUES: &'static [Self] = &[Self::Tpm, Self::Passphrase, Self::Hypervisor];
}

/// What the program runs, as its command line says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Role {
    /// The keyring itself: the vault opened `way`, the runtime vault in
    /// `runtime` where it is given.
    Hold {
        /// How the vault's passphrase is taken.
        way: Way,
        /// The runtime vault's directory.
        runtime: Option<PathBuf>,
    },
    /// The early unit.
    Early {
        /// How the vault's passphrase is taken.
        way: Way,
        /// The file the sealed early key is read from.
        sealed: PathBuf,
    },
    /// A file handed over to keep.
    Keep {
        /// The entry it is kept as.
        entry: String,
        /// The file.
        file: PathBuf,
    },
}

/// The role `invocation` asks for; none where it names no command of the
/// tree's or its operands do not read as the tree declares them, which the
/// tree's reading never gives.
#[must_use]
pub fn role(invocation: &Invocation) -> Option<Role> {
    let command = invocation.command();
    let first = |place| invocation.operand::<PathBuf>(place).ok();
    if std::ptr::eq(command, &raw const KEEP) {
        Some(Role::Keep {
            entry: invocation.operand::<String>(0).ok()?.into_iter().next()?,
            file: first(1)?.into_iter().next()?,
        })
    } else if std::ptr::eq(command, &raw const EARLY) {
        Some(Role::Early {
            way: invocation.operand::<Way>(0).ok()?.into_iter().next()?,
            sealed: first(1)?.into_iter().next()?,
        })
    } else {
        let way = [
            (&TPM, Way::Tpm),
            (&PASSPHRASE, Way::Passphrase),
            (&HYPERVISOR, Way::Hypervisor),
        ]
        .into_iter()
        .find_map(|(named, way)| std::ptr::eq(command, named).then_some(way))?;
        Some(Role::Hold {
            way,
            runtime: first(0)?.into_iter().next(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_arguments::{Invocation, faults};
    use atomos_testkit::command_line::started;

    use super::{COMMAND_LINE, Role, Way, role};

    /// The role `words` start, or why they start none.
    fn played(words: &[&str]) -> Result<Option<Role>, String> {
        started(&COMMAND_LINE, words)
            .map(|invocation| role(&invocation))
            .map_err(|why| why.to_string())
    }

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each way with and
    /// without the runtime vault, the early unit by each way, and a file
    /// handed over. Oracle: specification (decision 0031's ways, decision
    /// 0033's `keep`, Q-399's early unit).
    #[test]
    fn every_command_is_reached_with_its_operands() {
        let hold = |way, runtime: Option<&str>| Role::Hold {
            way,
            runtime: runtime.map(PathBuf::from),
        };
        let cases: [(&[&str], Role); 8] = [
            (&["tpm"], hold(Way::Tpm, None)),
            (&["passphrase"], hold(Way::Passphrase, None)),
            (
                &["hypervisor", "/var/lib/atomos-keyring/vault"],
                hold(Way::Hypervisor, Some("/var/lib/atomos-keyring/vault")),
            ),
            (
                &["tpm", "/var/lib/atomos-keyring/vault"],
                hold(Way::Tpm, Some("/var/lib/atomos-keyring/vault")),
            ),
            (
                &["early", "tpm", "/run/atomos-early/sealed"],
                Role::Early {
                    way: Way::Tpm,
                    sealed: PathBuf::from("/run/atomos-early/sealed"),
                },
            ),
            (
                &["early", "passphrase", "/s"],
                Role::Early {
                    way: Way::Passphrase,
                    sealed: PathBuf::from("/s"),
                },
            ),
            (
                &["early", "hypervisor", "/s"],
                Role::Early {
                    way: Way::Hypervisor,
                    sealed: PathBuf::from("/s"),
                },
            ),
            (
                &["keep", "ssh_host_ed25519_key", "/etc/ssh/a b"],
                Role::Keep {
                    entry: "ssh_host_ed25519_key".to_owned(),
                    file: PathBuf::from("/etc/ssh/a b"),
                },
            ),
        ];
        for (words, expected) in cases {
            assert_eq!(played(words), Ok(Some(expected)), "{words:?}");
        }
        // Each way's word is its command's name.
        let commands: Vec<&str> = [&super::TPM, &super::PASSPHRASE, &super::HYPERVISOR]
            .iter()
            .map(|command| command.name)
            .collect();
        let words: Vec<&str> = <Way as atomos_arguments::Choice>::NAMES
            .iter()
            .flat_map(|words| words.iter().copied())
            .collect();
        assert_eq!(commands, words);
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- no command, a way of
    /// no word, a word more after the runtime vault, `keep` and `early`
    /// short of an operand, and a way of no word to the early unit.
    /// Oracle: specification (GNU's refusals, as `atomos-arguments` words
    /// them: a unit's wrong line is refused, never read as a way).
    #[test]
    fn every_wrong_command_line_is_refused_in_gnu_s_words() {
        let cases: [(&[&str], &str); 6] = [
            (&[], "missing command"),
            (&["pin"], "unknown command 'pin'"),
            (
                &["hypervisor", "/run/atomos-vault", "x"],
                "extra operand 'x'",
            ),
            (&["keep", "k"], "missing file operand"),
            (&["early", "tpm"], "missing sealed operand"),
            (
                &["early", "pin", "/s"],
                "invalid argument 'pin' for 'WAY'\nValid arguments are:\n  - 'tpm'\n  - \
                 'passphrase'\n  - 'hypervisor'",
            ),
        ];
        for (words, why) in cases {
            let refused = played(words).err();
            let said = refused
                .as_deref()
                .and_then(|refused| refused.split_once("is refused by its tree: "))
                .map(|(_, why)| why);
            assert_eq!(said, Some(why), "{words:?}: {refused:?}");
        }
    }

    /// Verifies: REQ-ARG-17. Technique: boundary -- an invocation of the
    /// root, and of `keep` and `early` with no operand, which only a
    /// hand-made invocation is. Oracle: specification (no role: the
    /// program ends with the usage status).
    #[test]
    fn an_invocation_the_tree_never_gives_plays_no_role() {
        let of = |path| Invocation {
            path,
            given: Vec::new(),
            operands: Vec::new(),
            assigned: Vec::new(),
        };
        assert_eq!(role(&of(vec![COMMAND_LINE.root])), None);
        assert_eq!(role(&of(vec![COMMAND_LINE.root, &super::KEEP])), None);
        assert_eq!(role(&of(vec![COMMAND_LINE.root, &super::EARLY])), None);
    }
}
