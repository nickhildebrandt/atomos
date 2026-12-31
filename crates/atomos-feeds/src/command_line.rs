// SPDX-License-Identifier: Apache-2.0

//! The feeds' command line, `atomos-feeds COMMAND`, read by its tree in
//! `atomos-arguments`' model before anything starts (the owner,
//! 2026-12-23, D-20261223-0659-4), so that `--help` and `--version` are
//! answered as every program of atomos answers them and any other word is
//! refused in GNU's words with the usage status, 2 -- which no failure of
//! a run gives (1), and apart from [`RETRY`]:
//!
//! - `fetch`: the fetcher, which its timer starts (decision 0089);
//! - `take changed|listed`, `load`, `settle`: the firewall's and the
//!   resolver's loaders' steps (decision 0092);
//! - `reload ZONE...`: the resolver told to read each zone again;
//! - `metrics`: what the sets hold, answered on the connection its socket
//!   hands it (decision 0324);
//! - `data PROGRAM [WORD]...`: a program's data between its versions
//!   (decision 0428), the words after `data` read by the data's own run
//!   ([`crate::data::run`]).
//!
//! [`work`] reads an invocation of the tree as the [`Work`] it asks for.

use std::ffi::{OsStr, OsString};

use atomos_arguments::{
    Argument, Arity, Choice, Command, Exit, FAILURE, FromArgument, Invocation, Kind, Operand,
    Order, Program, SUCCESS, USAGE, Unreadable,
};
use atomos_dns::name::Name;

use crate::program::{CHANGED, LISTED, RETRY};

/// The feeds' command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// 75: a publisher could not be reached, and its unit starts the fetch
/// again soon ([`RETRY`], `EX_TEMPFAIL`).
static AGAIN: Exit = Exit {
    status: RETRY,
    meaning: "again: a publisher could not be reached; the unit starts the fetch again soon",
};

/// Every status the program ends with.
static EXITS: [&Exit; 4] = [&SUCCESS, &FAILURE, &USAGE, &AGAIN];

/// What a command ends with that fetches nothing.
static ENDS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Fetches the lists the machine goes by -- threat feeds, reputation lists and \
                  the countries' networks -- keeps each version, and loads them into the \
                  resolver's zones and the firewall's sets. Its units start each command; what \
                  it says goes to the journal.",
    commands: &[&FETCH, &TAKE, &LOAD, &SETTLE, &RELOAD, &METRICS, &DATA],
    exits: &EXITS,
    ..Command::named(
        "atomos-feeds",
        "Fetch and load the lists the machine goes by",
    )
};

/// `fetch`.
pub static FETCH: Command = Command {
    description: "Asks every feed the settings name whether it changed, and reads, checks and \
                  keeps each; requests the resolver's and the firewall's loaders where a zone or \
                  a list changed. Ends 75 where a publisher could not be reached.",
    exits: &EXITS,
    ..Command::named("fetch", "Fetch every feed")
};

/// A loader's request, by the name of its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// A zone changed: the resolver's loader's ([`CHANGED`]).
    Changed,
    /// A list changed: the firewall's loader's ([`LISTED`]).
    Listed,
}

/// The requests by their files' names.
impl Choice for Request {
    const NAMES: &'static [&'static [&'static str]] = &[&[CHANGED], &[LISTED]];
    const VALUES: &'static [Self] = &[Self::Changed, Self::Listed];
}

/// `take REQUEST`.
pub static TAKE: Command = Command {
    description: "Takes the request away, as a loader's first step, before anything is read.",
    operands: &[Operand::new(
        Argument::choice::<Request>("REQUEST"),
        Arity::One,
        "changed: the resolver's loader's; listed: the firewall's",
    )],
    exits: &ENDS,
    ..Command::named("take", "Take a loader's request away")
};

/// `load`.
pub static LOAD: Command = Command {
    description: "Writes the firewall's transaction: every set, filled again from what is kept \
                  and believed.",
    exits: &ENDS,
    ..Command::named("load", "Write the firewall's sets")
};

/// `settle`.
pub static SETTLE: Command = Command {
    description: "Follows the transaction nft committed: the connections tracked to or from a \
                  network the sets hold forgotten, and what they hold put where the monitoring \
                  reads it.",
    exits: &ENDS,
    ..Command::named("settle", "Follow the firewall's committed transaction")
};

/// A zone the resolver is told to read again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Zone(pub Name);

impl FromArgument for Zone {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        String::from_argument(word)?
            .parse()
            .map(Self)
            .map_err(|_| Unreadable::because("not a DNS name"))
    }
}

/// `reload ZONE...`.
pub static RELOAD: Command = Command {
    description: "Tells the resolver to read each zone again, in their order.",
    operands: &[Operand::new(
        Argument::new("ZONE", Kind::Text).read_as::<Zone>(),
        Arity::Some,
        "a zone the resolver reads again",
    )],
    exits: &ENDS,
    ..Command::named("reload", "Have the resolver read zones again")
};

/// `metrics`.
pub static METRICS: Command = Command {
    description: "Answers what the sets hold by io.systemd.Metrics on the connection its socket \
                  hands it, its standard input and output.",
    exits: &ENDS,
    ..Command::named("metrics", "Answer what the firewall's sets hold")
};

/// `data PROGRAM [WORD]...`.
pub static DATA: Command = Command {
    description: "Fetches a program's data between its versions -- the lists the catalogue \
                  takes for it -- of the project's router or of the publishers, and stages, \
                  compiles and swaps them whole. The words after data, the program first, are \
                  read by the data's own run, in their order.",
    operands: &[Operand::new(
        Argument::new("WORD", Kind::Text),
        Arity::Some,
        "the program, then the run's own words: --language CODE, --from ADDRESS, --serving",
    )],
    exits: &ENDS,
    order: Order::RequireOrder,
    ..Command::named("data", "Fetch a program's data")
};

/// What a run was asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Work {
    /// Fetch every feed.
    Fetch,
    /// Write the firewall's transaction.
    Load,
    /// Follow the transaction `nft` committed.
    Settle,
    /// Answer a reading of what the sets hold, over the connection.
    Metrics,
    /// Take a request away, by its name: [`CHANGED`] or [`LISTED`].
    Take(&'static str),
    /// Tell the resolver to read these zones again, in this order.
    Reload(Vec<Name>),
    /// Fetch a program's data, as these words after `data` ask.
    Data(Vec<OsString>),
}

/// The work `invocation` asks for; nothing where it names no command of the
/// tree's or its operands do not read as the tree declares them, which the
/// tree's reading never gives.
#[must_use]
pub fn work(invocation: &Invocation) -> Option<Work> {
    let command = invocation.command();
    if std::ptr::eq(command, &raw const FETCH) {
        Some(Work::Fetch)
    } else if std::ptr::eq(command, &raw const LOAD) {
        Some(Work::Load)
    } else if std::ptr::eq(command, &raw const SETTLE) {
        Some(Work::Settle)
    } else if std::ptr::eq(command, &raw const METRICS) {
        Some(Work::Metrics)
    } else if std::ptr::eq(command, &raw const TAKE) {
        let request = invocation.operand::<Request>(0).ok()?.into_iter().next()?;
        Some(Work::Take(match request {
            Request::Changed => CHANGED,
            Request::Listed => LISTED,
        }))
    } else if std::ptr::eq(command, &raw const RELOAD) {
        let zones = invocation.operand::<Zone>(0).ok()?;
        (!zones.is_empty())
            .then(|| Work::Reload(zones.into_iter().map(|Zone(name)| name).collect()))
    } else if std::ptr::eq(command, &raw const DATA) {
        let words = invocation.operand::<String>(0).ok()?;
        (!words.is_empty()).then(|| Work::Data(words.into_iter().map(OsString::from).collect()))
    } else {
        None
    }
}

/// What `words` ask, read by the tree as a unit's words are: the
/// invocation the tests of each command's work run.
#[cfg(test)]
pub(crate) fn invoked(words: &[&str]) -> Invocation {
    atomos_testkit_programs::command_line::started(&COMMAND_LINE, words)
        .unwrap_or_else(|why| panic!("{why}"))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use atomos_arguments::{Invocation, faults};
    use atomos_testkit_programs::command_line::started;

    use super::{COMMAND_LINE, Work, work};

    /// What `words` ask, or why they are refused.
    fn read(words: &[&str]) -> Result<Option<Work>, String> {
        started(&COMMAND_LINE, words)
            .map(|invocation| work(&invocation))
            .map_err(|why| why.to_string())
    }

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each command, each
    /// request, one zone and two, a program's data with and without the
    /// run's own words. Oracle: specification (decisions 0089,
    /// 0092 and 0324: the commands its units start it with).
    #[test]
    fn every_command_is_reached_with_its_operands() {
        let name = |text: &str| text.parse().unwrap_or_else(|_| panic!("{text}"));
        let words = |words: &[&str]| words.iter().map(OsString::from).collect::<Vec<_>>();
        let cases: [(&[&str], Work); 10] = [
            (&["fetch"], Work::Fetch),
            (&["load"], Work::Load),
            (&["settle"], Work::Settle),
            (&["metrics"], Work::Metrics),
            (&["take", "changed"], Work::Take("changed")),
            (&["take", "listed"], Work::Take("listed")),
            (
                &["reload", "feodo.threats.atomos.ts13.de"],
                Work::Reload(vec![name("feodo.threats.atomos.ts13.de")]),
            ),
            (
                &["reload", "a.example", "b.example"],
                Work::Reload(vec![name("a.example"), name("b.example")]),
            ),
            (&["data", "web"], Work::Data(words(&["web"]))),
            (
                &["data", "web", "--from", "10.0.0.1", "--language", "de"],
                Work::Data(words(&["web", "--from", "10.0.0.1", "--language", "de"])),
            ),
        ];
        for (words, expected) in cases {
            assert_eq!(read(words), Ok(Some(expected)), "{words:?}");
        }
    }

    /// Verifies: REQ-ARG-17, REQ-UNBOUND-5. Technique: partition -- no
    /// command, an unknown one, a word more, a request of no word, a
    /// reload of no zone and of a zone that is no name. Oracle:
    /// specification (GNU's refusals, as `atomos-arguments` words them:
    /// refused before anything is told).
    #[test]
    fn every_wrong_command_line_is_refused_in_gnu_s_words() {
        let cases: [(&[&str], &str); 8] = [
            (&[], "missing command"),
            (&["data"], "missing word operand"),
            (&["prepare"], "unknown command 'prepare'"),
            (&["fetch", "now"], "extra operand 'now'"),
            (
                &["take", "resolved"],
                "invalid argument 'resolved' for 'REQUEST'\nValid arguments are:\n  - \
                 'changed'\n  - 'listed'",
            ),
            (&["reload"], "missing zone operand"),
            (
                &["reload", "a..b"],
                "invalid argument 'a..b' for 'ZONE': not a DNS name",
            ),
            (
                &["reload", "feodo.threats.atomos.ts13.de", "a\\"],
                "invalid argument 'a\\\\' for 'ZONE': not a DNS name",
            ),
        ];
        for (words, why) in cases {
            let refused = read(words).err();
            let said = refused
                .as_deref()
                .and_then(|refused| refused.split_once("is refused by its tree: "))
                .map(|(_, why)| why);
            assert_eq!(said, Some(why), "{words:?}: {refused:?}");
        }
        // A word that is no text is no name.
        let unreadable = [
            std::ffi::OsString::from("reload"),
            <std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(vec![0xff]),
        ];
        assert_eq!(
            started(&COMMAND_LINE, &unreadable)
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some(
                "atomos-feeds [\"reload\", \"\\xFF\"] is refused by its tree: invalid argument \
                 '\\377' for 'ZONE': not UTF-8"
            )
        );
    }

    /// Verifies: REQ-ARG-17. Technique: boundary -- an invocation of the
    /// root, of `take` and of `reload` with no operand, which only a
    /// hand-made invocation is. Oracle: specification (nothing asked: the
    /// program ends with the usage status).
    #[test]
    fn an_invocation_the_tree_never_gives_asks_nothing() {
        let of = |path| Invocation {
            path,
            given: Vec::new(),
            operands: Vec::new(),
            assigned: Vec::new(),
        };
        assert_eq!(work(&of(vec![COMMAND_LINE.root])), None);
        assert_eq!(work(&of(vec![COMMAND_LINE.root, &super::TAKE])), None);
        assert_eq!(work(&of(vec![COMMAND_LINE.root, &super::RELOAD])), None);
        assert_eq!(work(&of(vec![COMMAND_LINE.root, &super::DATA])), None);
    }
}
