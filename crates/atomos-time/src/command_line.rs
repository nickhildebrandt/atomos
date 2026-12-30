// SPDX-License-Identifier: Apache-2.0

//! The time service's command line, `atomos-time COMMAND`: the role a
//! process plays, each the work of one unit (decision 0207), read by its
//! tree in `atomos-arguments`' model before anything starts (the owner,
//! 2026-12-23, D-20261223-0659-4), so that `--help` and `--version` are
//! answered as every program of atomos answers them and any other word is
//! refused in GNU's words with the usage status.
//!
//! - `synchronise`, `steer`, `serve [INTERFACE]`: the time service's units'
//!   processes;
//! - `wait [SECONDS]`, `status`, `check [FILE]`: what a unit that judges by
//!   the clock, a claim and the build's tests ask;
//! - `trusted`: the time trusted, for what destroys by the clock -- the
//!   backup's thinning -- or why none is ([`crate::trust`]);
//! - `vouched [forget]`: the latest time the machine vouches for, as the
//!   TPM's record holds it, printed -- or forgotten ([`crate::vouched`]);
//! - `retain-journal DAYS KEEPER DIRECTORY... [--optional=DIRECTORY]...
//!   [--namespace=NAME=DAYS]...`: the journal kept for its days by the
//!   clock as the service set it (decision 0295) -- a directory that may be
//!   missing named by the option, GNU's way, where systemd writes a `-`
//!   before its path -- and each namespace of journald's named beside it
//!   for days of its own: the diagnostic record's (decision 0352).
//!
//! [`role`] reads an invocation of the tree as the [`Role`] the program
//! runs.

use std::num::NonZeroU32;
use std::path::PathBuf;
use std::time::Duration;

use atomos_arguments::{
    Argument, Arity, Choice, Command, Exit, FAILURE, Flag, FromArgument, Invocation, Kind, Operand,
    Program, SUCCESS, USAGE, Unreadable,
};

use crate::program::{
    Directory, FORGET, HELD, JUMPED, Keeper, MACHINE_ID, NOT_YET, Namespace, Retained, STEERED,
    UNSETTABLE, UNTRUSTED, UNWAITED,
};

/// The time service's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// 3: `wait`'s seconds were up and the time service did not say the clock
/// is synchronised ([`NOT_YET`]).
static NOT_SYNCHRONISED: Exit = Exit {
    status: NOT_YET,
    meaning: "not yet: the seconds were up before the time service said the clock is \
              synchronised",
};

/// 255: `wait` could not judge the clock ([`UNWAITED`]): a failed
/// condition, never its skip, where a unit waits in its `ExecCondition=`.
static WAIT_FAILED: Exit = Exit {
    status: UNWAITED,
    meaning: "failed: the clock's state could not be read, or its changes watched; a unit's \
              condition that waits fails, and is never skipped, by it",
};

/// 4: the retention held archived files its days would remove by their
/// stamps ([`HELD`]).
static FILES_HELD: Exit = Exit {
    status: HELD,
    meaning: "held: files the days would remove were kept, the clock not set or a boot's never \
              recorded",
};

/// 5: `trusted` trusts no time ([`UNTRUSTED`]).
static NO_TIME_TRUSTED: Exit = Exit {
    status: UNTRUSTED,
    meaning: "untrusted: no time is trusted; nothing is to be destroyed or dated by the clock",
};

/// 6: `trusted` trusts the time, but the clock jumped ahead in this boot
/// ([`JUMPED`]).
static CLOCK_JUMPED: Exit = Exit {
    status: JUMPED,
    meaning: "jumped: the time is trusted, but the clock jumped ahead in this boot; nothing is \
              to be destroyed by it until the next",
};

/// Every status the program ends with.
static EXITS: [&Exit; 8] = [
    &SUCCESS,
    &FAILURE,
    &USAGE,
    &NOT_SYNCHRONISED,
    &FILES_HELD,
    &NO_TIME_TRUSTED,
    &CLOCK_JUMPED,
    &WAIT_FAILED,
];

/// What a role ends with that neither waits nor holds files.
static ENDS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Keeps the machine's clock over NTS from servers of independent operators, \
                  sets it by a process that holds CAP_SYS_TIME alone, serves it where the \
                  machine serves time, and keeps the journal for its days by the clock as it \
                  set it. Each command is the work of one of its units, which systemd starts; \
                  what it says goes to standard error, which the unit's journal reads.",
    commands: &[
        &SYNCHRONISE,
        &STEER,
        &WAIT,
        &STATUS,
        &TRUSTED,
        &VOUCHED,
        &CHECK,
        &SERVE,
        &RETAIN_JOURNAL,
    ],
    exits: &EXITS,
    ..Command::named("atomos-time", "Keep the machine's clock")
};

/// `synchronise`.
pub static SYNCHRONISE: Command = Command {
    description: "Asks the configured servers for the time over NTS, and the hypervisor's clock \
                  on a virtual machine, and has the steerer set the clock by them, until \
                  systemd's SIGTERM, when the clock's time is saved.",
    exits: &ENDS,
    ..Command::named("synchronise", "Keep the clock by the time servers")
};

/// `steer`.
pub static STEER: Command = Command {
    description: "Sets the clock as the synchronising process asks, within the steerer's \
                  bounds, on the socket systemd hands it as its standard input.",
    exits: &ENDS,
    ..Command::named("steer", "Set the clock as the synchronising process asks")
};

/// `wait [SECONDS]`.
pub static WAIT: Command = Command {
    description: "Ends once the time service says over its interface that the clock is \
                  synchronised, or with status 3 once the seconds are up; at once, asking \
                  once, where they are 0. With no seconds it waits until the clock is, or \
                  until the service says nothing can set it: the wait the target of the clock \
                  synchronised is reached by.",
    operands: &[Operand::new(
        Argument::new("SECONDS", Kind::Number),
        Arity::Optional,
        "how long to wait for the clock, in seconds; with none, until it is synchronised",
    )],
    exits: &[&SUCCESS, &WAIT_FAILED, &USAGE, &NOT_SYNCHRONISED],
    ..Command::named("wait", "Wait for the clock to be synchronised")
};

/// `status`.
pub static STATUS: Command = Command {
    description: "Prints what the time service says of the clock over its interface, on \
                  standard output.",
    exits: &ENDS,
    ..Command::named("status", "Print what the service knows of the clock")
};

/// `trusted`.
pub static TRUSTED: Command = Command {
    description: "Prints the time trusted, in whole seconds since 1970, for what destroys by the \
                  clock; ends with status 5, printing nothing, where no time is trusted, and \
                  with 6 where the clock jumped ahead in this boot.",
    exits: &[&SUCCESS, &USAGE, &NO_TIME_TRUSTED, &CLOCK_JUMPED],
    ..Command::named(crate::program::TRUSTED, "Print the time trusted")
};

/// What `vouched` is told to do besides printing: [`FORGET`] alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vouching {
    /// `forget`: the time vouched for forgotten.
    Forget,
}

/// The words after `vouched` by their meaning.
impl Choice for Vouching {
    const NAMES: &'static [&'static [&'static str]] = &[&[FORGET]];
    const VALUES: &'static [Self] = &[Self::Forget];
}

/// `vouched [forget]`.
pub static VOUCHED: Command = Command {
    description: "Prints the latest time the machine vouches for, as the TPM's record holds it, \
                  in whole seconds since 1970, or none where it was never written; with \
                  forget, writes nought into the record -- root's one way to lower a time kept \
                  ahead by an operator's fault -- and says so.",
    operands: &[Operand::new(
        Argument::choice::<Vouching>("FORGET"),
        Arity::Optional,
        "forget: the time vouched for forgotten rather than printed",
    )],
    exits: &ENDS,
    ..Command::named(
        crate::program::VOUCHED,
        "Print or forget the time the machine vouches for",
    )
};

/// `check [FILE]`.
pub static CHECK: Command = Command {
    description: "Reads the configuration as the service reads it, and refuses it as the \
                  service would.",
    operands: &[Operand::new(
        Argument::new("FILE", Kind::Path),
        Arity::Optional,
        "the configuration, /etc/atomos/time.yaml where none is named",
    )],
    exits: &ENDS,
    ..Command::named("check", "Check a configuration of the service")
};

/// `serve [INTERFACE]`.
pub static SERVE: Command = Command {
    description: "Answers NTS and plain NTP on the sockets systemd hands it, with the time the \
                  time service says over its interface, its certificate and key systemd's \
                  credentials.",
    operands: &[Operand::new(
        Argument::new("INTERFACE", Kind::Path),
        Arity::Optional,
        "the time service's interface asked, the synchronising process's where none is named",
    )],
    exits: &ENDS,
    ..Command::named("serve", "Serve the clock over NTS and NTP")
};

/// `--optional=DIRECTORY`: a directory of the journal that may be missing.
pub static OPTIONAL: Flag = Flag::long(
    "optional",
    "a directory of journald's that may be missing, said nothing of where it is",
)
.takes(Argument::new("DIRECTORY", Kind::Path))
.repeated();

/// `--namespace=NAME=DAYS`: a namespace of journald's kept beside the
/// journal for days of its own -- the diagnostic record's (decision 0352).
pub static NAMESPACE: Flag = Flag::long(
    "namespace",
    "a namespace of journald's kept beside the journal for its own days, 1 at least",
)
.takes(Argument::new("NAME=DAYS", Kind::Text).read_as::<Namespace>())
.repeated();

/// A namespace by its word, `NAME=DAYS` ([`Namespace::named`]).
impl FromArgument for Namespace {
    fn from_argument(word: &std::ffi::OsStr) -> Result<Self, Unreadable> {
        Self::named(&String::from_argument(word)?).ok_or_else(|| {
            Unreadable::because("not a name of letters, digits and dashes, '=' and 1 day at least")
        })
    }
}

/// `retain-journal DAYS KEEPER DIRECTORY... [--optional=DIRECTORY]...
/// [--namespace=NAME=DAYS]...`.
pub static RETAIN_JOURNAL: Command = Command {
    description: "Removes the journal's archived files older than the days by the clock as the \
                  time service set it, in this machine's journal in each directory, and ends \
                  with status 4 where it holds files it cannot date. A directory named as an \
                  operand must hold this machine's journal, and its absence is said; one named \
                  by --optional may be missing. Each namespace named by --namespace is kept for \
                  its own days in its directory beside the journal's, in each directory, and is \
                  never said missing.",
    flags: &[&OPTIONAL, &NAMESPACE],
    operands: &[
        Operand::new(
            Argument::new("DAYS", Kind::Number).read_as::<NonZeroU32>(),
            Arity::One,
            "how many days an entry is kept, 1 at least",
        ),
        Operand::new(
            Argument::choice::<Keeper>("KEEPER"),
            Arity::One,
            "what keeps the clock: steered (the steerer, which records each step) or \
             unsettable (nothing)",
        ),
        Operand::new(
            Argument::new("DIRECTORY", Kind::Path),
            Arity::Some,
            "a directory of journald's that must hold this machine's journal",
        ),
    ],
    exits: &[&SUCCESS, &FAILURE, &USAGE, &FILES_HELD],
    ..Command::named(
        crate::program::RETAIN_JOURNAL,
        "Keep the journal for its days by the set clock",
    )
};

/// The keepers by their words.
impl Choice for Keeper {
    const NAMES: &'static [&'static [&'static str]] = &[&[STEERED], &[UNSETTABLE]];
    const VALUES: &'static [Self] = &[Self::Steerer, Self::Nothing];
}

/// The role a process of the time service plays, as its command line says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Role {
    /// `synchronise`.
    Synchronise,
    /// `steer`.
    Steer,
    /// `wait [SECONDS]`: how long, or until the clock is synchronised.
    Wait(Option<Duration>),
    /// `status`.
    Status,
    /// `trusted`.
    Trusted,
    /// `vouched [forget]`: whether it forgets.
    Vouched {
        /// Whether `forget` was named.
        forget: bool,
    },
    /// `check [FILE]`: the configuration named, if one is.
    Check(Option<PathBuf>),
    /// `serve [INTERFACE]`: the interface named, if one is.
    Serve(Option<PathBuf>),
    /// `retain-journal ...`: what it is told.
    RetainJournal(Retained),
}

/// The role `invocation` asks for; none where it names no command of the
/// tree's or its words do not read as the tree declares them, which the
/// tree's reading never gives.
#[must_use]
pub fn role(invocation: &Invocation) -> Option<Role> {
    let command = invocation.command();
    let path = |place| {
        invocation
            .operand::<PathBuf>(place)
            .ok()
            .map(|named| named.into_iter().next())
    };
    if std::ptr::eq(command, &raw const SYNCHRONISE) {
        Some(Role::Synchronise)
    } else if std::ptr::eq(command, &raw const STEER) {
        Some(Role::Steer)
    } else if std::ptr::eq(command, &raw const WAIT) {
        let seconds = invocation.operand::<u64>(0).ok()?.into_iter().next();
        Some(Role::Wait(seconds.map(Duration::from_secs)))
    } else if std::ptr::eq(command, &raw const STATUS) {
        Some(Role::Status)
    } else if std::ptr::eq(command, &raw const TRUSTED) {
        Some(Role::Trusted)
    } else if std::ptr::eq(command, &raw const VOUCHED) {
        let named = invocation.operand::<Vouching>(0).ok()?;
        Some(Role::Vouched {
            forget: named.contains(&Vouching::Forget),
        })
    } else if std::ptr::eq(command, &raw const CHECK) {
        path(0).map(Role::Check)
    } else if std::ptr::eq(command, &raw const SERVE) {
        path(0).map(Role::Serve)
    } else if std::ptr::eq(command, &raw const RETAIN_JOURNAL) {
        let days = invocation
            .operand::<NonZeroU32>(0)
            .ok()?
            .into_iter()
            .next()?;
        let keeper = invocation.operand::<Keeper>(1).ok()?.into_iter().next()?;
        let required = invocation.operand::<PathBuf>(2).ok()?;
        let optional = invocation.values::<PathBuf>(&OPTIONAL).ok()?;
        let namespaces = invocation.values::<Namespace>(&NAMESPACE).ok()?;
        let directories = required
            .into_iter()
            .map(|path| Directory {
                path,
                required: true,
            })
            .chain(optional.into_iter().map(|path| Directory {
                path,
                required: false,
            }))
            .collect();
        Some(Role::RetainJournal(Retained {
            days: days.get(),
            keeper,
            directories,
            machine: PathBuf::from(MACHINE_ID),
            accounts: PathBuf::from(atomos_accounts::Database::Passwd.path()),
            namespaces,
        }))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use atomos_arguments::{Invocation, faults};
    use atomos_testkit::command_line::started;

    use super::{COMMAND_LINE, Role, role};
    use crate::program::{Directory, Keeper, MACHINE_ID, Namespace, Retained};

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

    /// Verifies: REQ-ARG-17. Technique: partition -- each command, with and
    /// without its optional operand, the retention over a required
    /// directory alone, over one of each, and with a namespace beside the
    /// journal. Oracle: specification (decision 0207's roles; decision
    /// 0295's retention, a directory that may be missing named by
    /// `--optional`; decision 0352's record, named by `--namespace`).
    #[test]
    fn every_command_is_reached_with_its_operands() {
        let directory = |path: &str, required| Directory {
            path: PathBuf::from(path),
            required,
        };
        let cases: [(&[&str], Role); 16] = [
            (&["synchronise"], Role::Synchronise),
            (&["steer"], Role::Steer),
            (&["wait", "180"], Role::Wait(Some(Duration::from_secs(180)))),
            (&["wait", "0"], Role::Wait(Some(Duration::ZERO))),
            (&["wait"], Role::Wait(None)),
            (&["status"], Role::Status),
            (&["trusted"], Role::Trusted),
            (&["vouched"], Role::Vouched { forget: false }),
            (&["vouched", "forget"], Role::Vouched { forget: true }),
            (&["check"], Role::Check(None)),
            (
                &["check", "t.yaml"],
                Role::Check(Some(PathBuf::from("t.yaml"))),
            ),
            (&["serve"], Role::Serve(None)),
            (&["serve", "/r"], Role::Serve(Some(PathBuf::from("/r")))),
            (
                &["retain-journal", "90", "unsettable", "/run/log/journal"],
                Role::RetainJournal(Retained {
                    days: 90,
                    keeper: Keeper::Nothing,
                    directories: vec![directory("/run/log/journal", true)],
                    machine: PathBuf::from(MACHINE_ID),
                    accounts: PathBuf::from(atomos_accounts::Database::Passwd.path()),
                    namespaces: Vec::new(),
                }),
            ),
            (
                &[
                    "retain-journal",
                    "1",
                    "steered",
                    "/var/log/journal",
                    "--optional=/run/log/journal",
                ],
                Role::RetainJournal(Retained {
                    days: 1,
                    keeper: Keeper::Steerer,
                    directories: vec![
                        directory("/var/log/journal", true),
                        directory("/run/log/journal", false),
                    ],
                    machine: PathBuf::from(MACHINE_ID),
                    accounts: PathBuf::from(atomos_accounts::Database::Passwd.path()),
                    namespaces: Vec::new(),
                }),
            ),
            (
                &[
                    "retain-journal",
                    "--namespace=atomos-record=7",
                    "90",
                    "steered",
                    "/var/log/journal",
                ],
                Role::RetainJournal(Retained {
                    days: 90,
                    keeper: Keeper::Steerer,
                    directories: vec![directory("/var/log/journal", true)],
                    machine: PathBuf::from(MACHINE_ID),
                    accounts: PathBuf::from(atomos_accounts::Database::Passwd.path()),
                    namespaces: vec![Namespace {
                        name: "atomos-record".to_owned(),
                        days: 7,
                    }],
                }),
            ),
        ];
        for (words, expected) in cases {
            assert_eq!(played(words), Ok(Some(expected)), "{words:?}");
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition, boundary -- no command,
    /// an unknown one, a missing and an extra operand, a number that is
    /// none, 0 days, a sign, a keeper of no word, and systemd's `-` before
    /// a directory, which getopt reads as options, and a namespace without
    /// its days or its name. Oracle: specification (GNU's refusals, as
    /// `atomos-arguments` words them; days 1 at least, decision 0295 and
    /// decision 0352).
    #[test]
    fn every_wrong_command_line_is_refused_in_gnu_s_words() {
        let refused = |words: &[&str]| {
            played(words)
                .err()
                .map(|why| why.split_once(": ").map(|(_, why)| why.to_owned()))
        };
        let cases: [(&[&str], &str); 16] = [
            (&[], "missing command"),
            (&["trusted", "now"], "extra operand 'now'"),
            (
                &["vouched", "forgot"],
                "invalid argument 'forgot' for 'FORGET'\nValid arguments are:\n  - 'forget'",
            ),
            (&["vouched", "forget", "now"], "extra operand 'now'"),
            (
                &["synchronize"],
                "unknown command 'synchronize'\nThe nearest command is 'synchronise'.",
            ),
            (&["wait", "1", "2"], "extra operand '2'"),
            (&["serve", "a", "b"], "extra operand 'b'"),
            (
                &["wait", "soon"],
                "invalid argument 'soon' for 'SECONDS': not a decimal number",
            ),
            (
                &["wait", "+5"],
                "invalid argument '+5' for 'SECONDS': not a decimal number",
            ),
            (
                &["retain-journal", "90", "steered"],
                "missing directory operand",
            ),
            (
                &["retain-journal", "0", "unsettable", "/var/log/journal"],
                "invalid argument '0' for 'DAYS': out of range",
            ),
            (
                &["retain-journal", "ninety", "steered", "/var/log/journal"],
                "invalid argument 'ninety' for 'DAYS': not a decimal number",
            ),
            (
                &["retain-journal", "90", "sometimes", "/var/log/journal"],
                "invalid argument 'sometimes' for 'KEEPER'\nValid arguments are:\n  - \
                 'steered'\n  - 'unsettable'",
            ),
            (
                &["retain-journal", "90", "steered", "-/run/log/journal"],
                "invalid option -- '/'",
            ),
            (
                &[
                    "retain-journal",
                    "--namespace=atomos-record=ninety",
                    "90",
                    "steered",
                    "/var/log/journal",
                ],
                "invalid argument 'atomos-record=ninety' for '--namespace': not a name of \
                 letters, digits and dashes, '=' and 1 day at least",
            ),
            (
                &[
                    "retain-journal",
                    "--namespace==90",
                    "90",
                    "steered",
                    "/var/log/journal",
                ],
                "invalid argument '=90' for '--namespace': not a name of letters, digits and \
                 dashes, '=' and 1 day at least",
            ),
        ];
        for (words, why) in cases {
            assert_eq!(refused(words), Some(Some(why.to_owned())), "{words:?}");
        }
    }

    /// Verifies: REQ-ARG-17. Technique: boundary -- an invocation of the
    /// root, and of a command whose operand does not read, which only a
    /// hand-made invocation is. Oracle: specification (no role: the
    /// program ends with the usage status).
    #[test]
    fn an_invocation_the_tree_never_gives_plays_no_role() {
        let root = Invocation {
            path: vec![COMMAND_LINE.root],
            given: Vec::new(),
            operands: Vec::new(),
            assigned: Vec::new(),
        };
        assert_eq!(role(&root), None);
        let unread = Invocation {
            path: vec![COMMAND_LINE.root, &super::WAIT],
            given: Vec::new(),
            operands: vec!["soon".into()],
            assigned: vec![0],
        };
        assert_eq!(role(&unread), None);
        let none = Invocation {
            path: vec![COMMAND_LINE.root, &super::RETAIN_JOURNAL],
            given: Vec::new(),
            operands: Vec::new(),
            assigned: Vec::new(),
        };
        assert_eq!(role(&none), None);
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- every start of the service
    /// another crate's tests hold (the claims' status and the boot's wait),
    /// each crate's golden read where it lies. Oracle: specification (the
    /// tree).
    #[test]
    fn every_start_another_crate_holds_is_read_by_the_tree() {
        let held = atomos_testkit::command_line::unread_held(
            &COMMAND_LINE,
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        );
        assert_eq!(held.unread, Vec::<String>::new());
        assert_eq!(held.places, ["atomos-config/status", "atomos-config/wait"]);
    }
}
