// SPDX-License-Identifier: Apache-2.0

//! The keyring's command line, read by its tree in `atomos-arguments`'
//! model before anything starts (the owner, 2026-12-23,
//! D-20261223-0659-4), so that `--help` and `--version` are answered as
//! every program of atomos answers them and any other word is refused in
//! GNU's words with the usage status -- where a wrong word once ended as a
//! vault that does not open:
//!
//! - `atomos-keyring [--keyboard=LAYOUT] tpm|passphrase|hypervisor
//!   [KEPT-IN]`: the keyring itself, the vault opened the way its command
//!   names, and the device vault in `KEPT-IN` where the machine keeps one
//!   -- as its unit starts it, the layout a person types the passphrase in
//!   before the command where it asks one;
//! - `atomos-keyring [--keyboard=LAYOUT] early WAY [without-early-key]`:
//!   the early unit (Q-399; roadmap M4.60), without the early key where
//!   no dataset is its, the way named by its whole word alone ([`Way`]);
//! - `atomos-keyring shut`: whether the vault's seal is shut, what the
//!   claim `vault:seal_shut/tpm` runs once its moment is over (roadmap
//!   M4.60);
//! - `atomos-keyring keep ENTRY FILE`: what a unit runs to hand a file over
//!   (decision 0033);
//! - `atomos-keyring opened`: what `atomos-vault-opened.service` runs;
//! - `atomos-keyring kept`: what the device vault's gate runs
//!   ([`crate::decided`]);
//! - `atomos-keyring ended [WORDS]`: what the keyring's unit starts as it
//!   fails, which says its end, naming the units the build named in
//!   `WORDS` (`atomos_keyring::ended`; the coordinator's ruling on speed-r15
//!   D-1 (a), 2026-12-31);
//! - `atomos-keyring host-key UNIT CREDENTIAL AGENT PUBLIC ADDING`: the SSH
//!   host key agent's main process, and `atomos-keyring host-key-added
//!   ADDING`, what its unit runs once its `ssh-agent` listens
//!   (`atomos_keyring::host_key`);
//! - `atomos-keyring host-key-public CREDENTIAL PUBLIC`: what the agent's
//!   unit runs where the key is its credential and no keyring's, which
//!   writes the key's public half as `host-key` writes it.
//!
//! [`role`] reads an invocation of the tree as the [`Role`] the program
//! runs.

use std::path::PathBuf;

use atomos_arguments::{
    Argument, Arity, Choice, Command, Exit, FAILURE, Flag, FromArgument, Invocation, Kind, Operand,
    Program, SUCCESS, USAGE, Unreadable,
};

use crate::decided::{KEPT, REFUSED};
use crate::state::MEASURED_STATE_CHANGED;

/// The keyring's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// 69: the status `opened`, `kept` and `early` declare to systemd as their
/// success -- the machine's measured state changed, or the device vault
/// refused at this start: the machine's state, never the version's.
pub static DECLARED: Exit = Exit {
    status: MEASURED_STATE_CHANGED,
    meaning: "declared: the machine's measured state changed, or the device vault is refused \
              at this start",
};

const _: () = assert!(MEASURED_STATE_CHANGED == REFUSED);

/// Every status the program ends with.
static EXITS: [&Exit; 4] = [&SUCCESS, &FAILURE, &USAGE, &DECLARED];

/// `--keyboard=LAYOUT`: the layout a person types the passphrase in, where
/// the keyring asks one (`atomos_config::schema::vault::KEYBOARD_OPTION`).
pub static KEYBOARD: Flag = Flag::long(
    "keyboard",
    "the keyboard layout a person types the vault's passphrase in",
)
.takes(Argument::new("LAYOUT", Kind::Text))
.global();

/// The program.
static ROOT: Command = Command {
    description: "Opens the machine's vault, holds it open and answers from it: NetworkManager's \
                  secrets, systemd's credentials, what units hand it to keep. Its units start \
                  it; what it says goes to the journal and, where the vault does not open, to \
                  the console, and the keyring stays up saying why.",
    flags: &[&KEYBOARD],
    commands: &[
        &TPM,
        &PASSPHRASE,
        &HYPERVISOR,
        &EARLY,
        &SHUT,
        &KEEP,
        &OPENED,
        &KEPT_ASKED,
        &ENDED,
        &HOST_KEY,
        &HOST_KEY_ADDED,
        &HOST_KEY_PUBLIC,
    ],
    exits: &EXITS,
    ..Command::named("atomos-keyring", "Hold the machine's vault open")
};

/// The device vault's directory, which every way of opening takes.
static KEPT_IN: [Operand; 1] = [Operand::new(
    Argument::new("KEPT-IN", Kind::Path),
    Arity::Optional,
    "the device vault's directory on the first pool, where the machine keeps one",
)];

/// What the keyring itself ends with: only failed -- what it answers broke
/// -- or refused.
static HOLDS: [&Exit; 2] = [&FAILURE, &USAGE];

/// `tpm [KEPT-IN]`.
pub static TPM: Command = Command {
    description: "Opens the vault with the unlock key its TPM keeps, from the seal on the ESP \
                  (decision 0258), and holds it open.",
    operands: &KEPT_IN,
    exits: &HOLDS,
    ..Command::named("tpm", "Open the vault by its TPM and hold it")
};

/// `passphrase [KEPT-IN]`.
pub static PASSPHRASE: Command = Command {
    description: "Opens the vault with a passphrase asked through systemd's password agents, \
                  asked again while it is wrong, and holds it open.",
    operands: &KEPT_IN,
    exits: &HOLDS,
    ..Command::named("passphrase", "Open the vault by a passphrase and hold it")
};

/// `hypervisor [KEPT-IN]`.
pub static HYPERVISOR: Command = Command {
    description: "Opens the vault with the credential a virtual machine's hypervisor passes \
                  (Q-123), and holds it open.",
    operands: &KEPT_IN,
    exits: &HOLDS,
    ..Command::named(
        "hypervisor",
        "Open the vault by the hypervisor's credential and hold it",
    )
};

/// `early WAY [without-early-key]`.
pub static EARLY: Command = Command {
    description: "Opens the vault the way the vault opens -- where the TPM opens it, before \
                  any pool is read, the one unit that opens the seal (roadmap M4.60) --, \
                  derives the early key from the unlock key that opened it, and gives it to \
                  the unit that loads it into the device vault's and the journal's datasets \
                  (Q-399), and the unlock key to the keyring; with without-early-key, the \
                  unlock key alone. Ends with the declared status where the machine's \
                  measured state changed.",
    operands: &[
        Operand::new(
            Argument::new("WAY", Kind::Text).read_as::<Way>(),
            Arity::One,
            "how the vault is opened, by its whole word: tpm, passphrase or hypervisor",
        ),
        Operand::new(
            Argument::choice::<Keyless>("EARLY-KEY"),
            Arity::Optional,
            "without-early-key where no dataset is the early key's",
        ),
    ],
    exits: &EXITS,
    ..Command::named("early", "Give the first pool's early key")
};

/// The word after the early unit's way that leaves the early key out
/// ([`atomos_vault::WITHOUT_EARLY_KEY`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keyless {
    /// `without-early-key`: no dataset is the early key's.
    WithoutEarlyKey,
}

/// Its one word.
impl Choice for Keyless {
    const NAMES: &'static [&'static [&'static str]] = &[&[atomos_vault::WITHOUT_EARLY_KEY]];
    const VALUES: &'static [Self] = &[Self::WithoutEarlyKey];
}

/// `shut` ([`atomos_vault::SEAL_SHUT`]).
pub static SHUT: Command = Command {
    description: "Asks the TPM to open the vault's seal, as the early unit asks it, and ends \
                  well only where the TPM refuses it for its policy: the seal is shut. Fails \
                  where it opened, which is an alarm, or could not be asked. The claim \
                  vault:seal_shut/tpm runs it once the moment the seal opens in is over \
                  (roadmap M4.60).",
    exits: &[&SUCCESS, &FAILURE, &USAGE],
    ..Command::named(
        atomos_vault::SEAL_SHUT,
        "Say whether the vault's seal is shut",
    )
};

/// `keep ENTRY FILE`.
pub static KEEP: Command = Command {
    description: "Hands the file to the keyring to keep as the entry, and takes it -- and its \
                  public half beside it -- from where it was once it is kept (decision 0033).",
    operands: &[
        Operand::new(
            Argument::new("ENTRY", Kind::Text).read_as::<String>(),
            Arity::One,
            "the entry of the device vault it is kept as",
        ),
        Operand::new(
            Argument::new("FILE", Kind::Path),
            Arity::One,
            "the file handed over",
        ),
    ],
    exits: &[&SUCCESS, &FAILURE, &USAGE],
    ..Command::named("keep", "Hand a file to the keyring to keep")
};

/// `opened`.
pub static OPENED: Command = Command {
    description: "Ends well where the keyring holds the vault open -- its socket that gives \
                  secrets is there --, with the declared status where the machine's measured \
                  state keeps it shut, and fails otherwise. atomos-vault-opened.service runs it.",
    exits: &EXITS,
    ..Command::named("opened", "Say whether the vault is open")
};

/// `kept`.
pub static KEPT_ASKED: Command = Command {
    description: "Asks whether the device vault is kept at this start, and ends with the \
                  declared status where it is refused -- lost, not made, not open, or not \
                  known. The device vault's gate runs it.",
    exits: &EXITS,
    ..Command::named(KEPT, "Say whether the device vault is kept")
};

/// `ended [WORDS]`.
pub static ENDED: Command = Command {
    description: "Says the keyring's end as systemd told it to the unit the keyring's unit \
                  starts as it fails, once and at the critical priority, naming the units the \
                  build named in WORDS: after given, those the keyring's tables give a secret \
                  to as systemd starts them; after keeping, those whose own program keeps what \
                  it took. Says nothing where the keyring said its own stop; ends with the \
                  usage status where no end was told or WORDS name no units.",
    operands: &[Operand::new(
        Argument::new("WORDS", Kind::Text).read_as::<String>(),
        Arity::Any,
        "given and keeping, each before the units it names",
    )],
    exits: &[&SUCCESS, &USAGE],
    ..Command::named("ended", "Say the keyring's end")
};

/// `host-key UNIT CREDENTIAL AGENT PUBLIC ADDING`.
pub static HOST_KEY: Command = Command {
    description: "The SSH host key agent's main process: takes the host key from the keyring \
                  at a boot's first start, or from the record systemd's descriptor store \
                  hands back at a restart, writes its public half, adds it to the agent once \
                  its unit asks at ADDING, and ends when the agent ends.",
    operands: &[
        Operand::new(
            Argument::new("UNIT", Kind::Text).read_as::<String>(),
            Arity::One,
            "the agent's unit, as the keyring's table names it",
        ),
        Operand::new(
            Argument::new("CREDENTIAL", Kind::Text).read_as::<String>(),
            Arity::One,
            "the credential the table gives it the key as",
        ),
        Operand::new(
            Argument::new("AGENT", Kind::Path),
            Arity::One,
            "the agent's socket",
        ),
        Operand::new(
            Argument::new("PUBLIC", Kind::Path),
            Arity::One,
            "where the key's public half is written",
        ),
        Operand::new(
            Argument::new("ADDING", Kind::Path),
            Arity::One,
            "the socket it is asked at to add the key",
        ),
    ],
    exits: &[&SUCCESS, &FAILURE, &USAGE],
    ..Command::named("host-key", "Hold the SSH host key for its agent")
};

/// `host-key-added ADDING`.
pub static HOST_KEY_ADDED: Command = Command {
    description: "Asks the host key agent's main process at ADDING to add the key to the \
                  agent, and ends once it is added: what the agent's unit runs after its \
                  ssh-agent listens, so that the unit is up only with the key in.",
    operands: &[Operand::new(
        Argument::new("ADDING", Kind::Path),
        Arity::One,
        "the socket the main process is asked at",
    )],
    exits: &[&SUCCESS, &FAILURE, &USAGE],
    ..Command::named("host-key-added", "Have the host key added to its agent")
};

/// `host-key-public CREDENTIAL PUBLIC`.
pub static HOST_KEY_PUBLIC: Command = Command {
    description: "Writes the public half of the host key the agent's unit is given as its \
                  credential CREDENTIAL to PUBLIC, as host-key writes it: what the agent's \
                  unit runs where no vault keeps the key, once the agent holds it.",
    operands: &[
        Operand::new(
            Argument::new("CREDENTIAL", Kind::Text).read_as::<String>(),
            Arity::One,
            "the credential the unit is given the key as",
        ),
        Operand::new(
            Argument::new("PUBLIC", Kind::Path),
            Arity::One,
            "where the key's public half is written",
        ),
    ],
    exits: &[&SUCCESS, &FAILURE, &USAGE],
    ..Command::named("host-key-public", "Write the host key's public half")
};

/// How the vault is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// The unlock key the TPM keeps (decision 0258).
    Tpm,
    /// A passphrase a person types.
    Passphrase,
    /// The credential the hypervisor passes (Q-123).
    Hypervisor,
}

impl Way {
    /// Every way, in the order the tree lists their commands.
    pub const ALL: [Self; 3] = [Self::Tpm, Self::Passphrase, Self::Hypervisor];

    /// The way's word, its command's name.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Tpm => "tpm",
            Self::Passphrase => "passphrase",
            Self::Hypervisor => "hypervisor",
        }
    }
}

/// A way read by its whole word alone, as the keyring's own reading: a
/// word that opens the vault is never a choice the shared grammar makes
/// whole from a prefix (`atomos_arguments::argmatch`, gnulib's, which every
/// other choice of atomos's programs is read by), as GNU's `rm` takes
/// `--no-preserve-root` by its whole name (`Abbreviation::Whole`) -- so
/// `early t` is refused, never the TPM's way (the coordinator, 2027-01-01
/// 13:55, on archreview-r185 R185-5 (b); REQ-VAULT-357).
impl FromArgument for Way {
    fn from_argument(word: &std::ffi::OsStr) -> Result<Self, Unreadable> {
        Self::ALL
            .into_iter()
            .find(|way| way.word().as_bytes() == word.as_encoded_bytes())
            .ok_or_else(|| {
                let [first, second, third] = Self::ALL.map(Self::word);
                Unreadable::because(format!(
                    "a way is taken by its whole word alone: '{first}', '{second}' or '{third}'"
                ))
            })
    }
}

/// What the program runs, as its command line says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Role {
    /// The keyring itself: the vault opened `way`, the device vault in
    /// `kept_in` where it is given.
    Hold {
        /// How the vault is opened.
        way: Way,
        /// The device vault's directory.
        kept_in: Option<PathBuf>,
    },
    /// The early unit, the vault opened `way`, deriving the early key
    /// where `early_key`.
    Early {
        /// How the vault is opened.
        way: Way,
        /// Whether the early key is derived and given.
        early_key: bool,
    },
    /// Whether the vault's seal is shut.
    Shut,
    /// A file handed over to keep.
    Keep {
        /// The entry it is kept as.
        entry: String,
        /// The file.
        file: PathBuf,
    },
    /// Whether the keyring holds the vault open.
    Opened,
    /// Whether the device vault is kept at this start.
    Kept,
    /// The keyring's end said, naming the units of `words`.
    Ended {
        /// The words after the command, as the build writes them.
        words: Vec<String>,
    },
    /// The SSH host key agent's main process.
    HostKey {
        /// The agent's unit.
        unit: String,
        /// The credential the keyring's table gives it the key as.
        credential: String,
        /// The agent's socket.
        agent: PathBuf,
        /// Where the public half is written.
        public: PathBuf,
        /// The socket it is asked at to add the key.
        adding: PathBuf,
    },
    /// The host key added to the agent, asked at `adding`.
    HostKeyAdded {
        /// The socket the main process is asked at.
        adding: PathBuf,
    },
    /// The public half of the host key the unit's credential `credential`
    /// holds, written to `public`.
    HostKeyPublic {
        /// The credential the unit is given the key as.
        credential: String,
        /// Where the public half is written.
        public: PathBuf,
    },
}

/// The layout `invocation` names a person types the passphrase in, where it
/// names one.
#[must_use]
pub fn keyboard(invocation: &Invocation) -> Option<String> {
    invocation.value::<String>(&KEYBOARD).ok().flatten()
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
            early_key: invocation.operand::<Keyless>(1).ok()?.is_empty(),
        })
    } else if std::ptr::eq(command, &raw const SHUT) {
        Some(Role::Shut)
    } else if std::ptr::eq(command, &raw const OPENED) {
        Some(Role::Opened)
    } else if std::ptr::eq(command, &raw const KEPT_ASKED) {
        Some(Role::Kept)
    } else if std::ptr::eq(command, &raw const ENDED) {
        Some(Role::Ended {
            words: invocation.operand::<String>(0).ok()?,
        })
    } else if std::ptr::eq(command, &raw const HOST_KEY) {
        let text = |place| invocation.operand::<String>(place).ok()?.into_iter().next();
        Some(Role::HostKey {
            unit: text(0)?,
            credential: text(1)?,
            agent: first(2)?.into_iter().next()?,
            public: first(3)?.into_iter().next()?,
            adding: first(4)?.into_iter().next()?,
        })
    } else if std::ptr::eq(command, &raw const HOST_KEY_ADDED) {
        Some(Role::HostKeyAdded {
            adding: first(0)?.into_iter().next()?,
        })
    } else if std::ptr::eq(command, &raw const HOST_KEY_PUBLIC) {
        Some(Role::HostKeyPublic {
            credential: invocation.operand::<String>(0).ok()?.into_iter().next()?,
            public: first(1)?.into_iter().next()?,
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
            kept_in: first(0)?.into_iter().next(),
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
    /// without the runtime vault, the early unit by each way, with and
    /// without the early key, whether the seal is shut, and a file handed
    /// over. Oracle: specification (decision 0031's ways, decision 0033's
    /// `keep`, Q-399's early unit, roadmap M4.60's `shut` and
    /// `without-early-key`, as the unit builder writes them).
    #[test]
    fn every_command_is_reached_with_its_operands() {
        let hold = |way, kept_in: Option<&str>| Role::Hold {
            way,
            kept_in: kept_in.map(PathBuf::from),
        };
        let cases: [(&[&str], Role); 12] = [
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
                &["early", "tpm"],
                Role::Early {
                    way: Way::Tpm,
                    early_key: true,
                },
            ),
            (
                &["early", "tpm", "without-early-key"],
                Role::Early {
                    way: Way::Tpm,
                    early_key: false,
                },
            ),
            (
                &["--keyboard", "de", "early", "passphrase"],
                Role::Early {
                    way: Way::Passphrase,
                    early_key: true,
                },
            ),
            (&["shut"], Role::Shut),
            (
                &["--keyboard=de", "passphrase"],
                hold(Way::Passphrase, None),
            ),
            (&["opened"], Role::Opened),
            (&["kept"], Role::Kept),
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
        // The layout, before the command as the unit writes it.
        let invocation = started(&COMMAND_LINE, &["--keyboard", "de", "passphrase"])
            .unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(super::keyboard(&invocation).as_deref(), Some("de"));
        // Each way's word is its command's name.
        let commands: Vec<&str> = [&super::TPM, &super::PASSPHRASE, &super::HYPERVISOR]
            .iter()
            .map(|command| command.name)
            .collect();
        let words: Vec<&str> = Way::ALL.into_iter().map(Way::word).collect();
        assert_eq!(commands, words);
    }

    /// Verifies: REQ-VAULT-357. Technique: partition (the early unit's
    /// operands as declared). Oracle: the coordinator's ruling of
    /// 2027-01-01 13:55 (a way is taken by its whole word alone): the
    /// early unit's way is a word [`Way`]'s own reading checks, never a
    /// choice the shared grammar makes whole from a prefix before any check
    /// is asked. Escape: ESC-106.
    #[test]
    fn the_early_unit_s_way_is_read_by_the_keyring_s_own_reading() {
        let Some(way) = super::EARLY
            .operands
            .first()
            .map(|operand| &operand.argument)
        else {
            panic!("the early unit takes no operand");
        };
        assert_eq!((way.name, way.kind), ("WAY", atomos_arguments::Kind::Text));
        for word in Way::ALL.map(Way::word) {
            assert_eq!((way.check)(std::ffi::OsStr::new(word)).ok(), Some(()));
        }
        assert!((way.check)(std::ffi::OsStr::new("t")).is_err());
    }

    /// Verifies: REQ-ARG-17. Technique: partition over the words beside
    /// the keyring -- `ended` with no word and with the tables' words,
    /// `host-key` with its unit, credential and three places,
    /// `host-key-added` with its place, and `host-key-public` with its
    /// credential and place. Oracle: specification (the coordinator's
    /// ruling on speed-r15 D-1 (a), 2026-12-31, and hostkeyshellfree's
    /// brief, as the unit builder writes the words).
    #[test]
    fn the_words_beside_the_keyring_are_reached_with_their_operands() {
        let cases: [(&[&str], Role); 5] = [
            (&["ended"], Role::Ended { words: Vec::new() }),
            (
                &["ended", "given", "ntpd.service", "keeping", "agent.service"],
                Role::Ended {
                    words: ["given", "ntpd.service", "keeping", "agent.service"]
                        .map(str::to_owned)
                        .to_vec(),
                },
            ),
            (
                &[
                    "host-key",
                    "agent.service",
                    "key",
                    "/run/a/agent",
                    "/run/a/key.pub",
                    "/run/a/add",
                ],
                Role::HostKey {
                    unit: "agent.service".to_owned(),
                    credential: "key".to_owned(),
                    agent: PathBuf::from("/run/a/agent"),
                    public: PathBuf::from("/run/a/key.pub"),
                    adding: PathBuf::from("/run/a/add"),
                },
            ),
            (
                &["host-key-added", "/run/a/add"],
                Role::HostKeyAdded {
                    adding: PathBuf::from("/run/a/add"),
                },
            ),
            (
                &["host-key-public", "key", "/run/a/key.pub"],
                Role::HostKeyPublic {
                    credential: "key".to_owned(),
                    public: PathBuf::from("/run/a/key.pub"),
                },
            ),
        ];
        for (words, expected) in cases {
            assert_eq!(played(words), Ok(Some(expected)), "{words:?}");
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- no command, a way of
    /// no word, a word more after the device vault and after `shut`,
    /// `keep`, `early` and `host-key-public` short of an operand, a way of
    /// no word to the early unit, and a word after its way that is not
    /// `without-early-key`.
    /// Oracle: specification (GNU's refusals, as `atomos-arguments` words
    /// them: a unit's wrong line is refused, never read as a way).
    #[test]
    fn every_wrong_command_line_is_refused_in_gnu_s_words() {
        let cases: [(&[&str], &str); 10] = [
            (&[], "missing command"),
            (&["pin"], "unknown command 'pin'"),
            (
                &["hypervisor", "/run/atomos-vault", "x"],
                "extra operand 'x'",
            ),
            (&["keep", "k"], "missing file operand"),
            (&["early"], "missing way operand"),
            (
                &["early", "pin"],
                "invalid argument 'pin' for 'WAY': a way is taken by its whole word alone: \
                 'tpm', 'passphrase' or 'hypervisor'",
            ),
            (
                &["early", "tpm", "with-it"],
                "invalid argument 'with-it' for 'EARLY-KEY'\nValid arguments are:\n  - \
                 'without-early-key'",
            ),
            (
                &["early", "tpm", "without-early-key", "again"],
                "extra operand 'again'",
            ),
            (&["shut", "tpm"], "extra operand 'tpm'"),
            (&["host-key-public", "key"], "missing public operand"),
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
