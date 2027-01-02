// SPDX-License-Identifier: Apache-2.0

//! The project ledger as the project's replica holds it (decision 0349 as
//! amended on 2026-12-27, research `project-store.md` §6.14): `atomos
//! ledger list`, every act in order, and the ledger's part of `atomos
//! journal verify` ([`verdict`]), the whole ledger verified and what it
//! says of the project now -- one verb of the one verdict, never a second.
//!
//! Both read the replica beside the project's file and judge every entry
//! where it stands, against the project's admission register (decision
//! 0379), which alone says who may sign -- the register beside the
//! project's file, or the empty one where it keeps none, and a refusal
//! where it is lost ([`crate::register::Lost`]); neither writes.
//!
//! **What the replica is held to is the project's vault's, never its own
//! directory's** (the coordinator's ruling of 2026-12-29 on decision
//! 0349): the vault keeps, beside the register's seeds, the seed of the
//! ledger's checkpoint key, [`SEED`], its log's origin, [`ORIGIN`], and the
//! highest checkpoint of the ledger its writer kept, [`HELD`] -- all among
//! the entries the vault's commands refuse to change
//! ([`crate::register::ENTRIES`]). The ledger's one key is the one the seed
//! makes under that origin. A replica whose head another key signed, or
//! that is of another log, is refused saying what differs, and one put back
//! under the highest checkpoint held, a fork of it, a tile of it gone, or an
//! entry that does not hold is said as the verdict it is: it does not hold.
//!
//! **Only `atomos journal verify` holds the replica to that trust**, and
//! it asks the passphrase of the administrator's key for it once, where the
//! project keeps a vault; a command that only reads never asks it a second
//! time, and `atomos ledger list` never asks it at all (the coordinator's
//! ruling of 2026-12-29). Without the key -- nobody at a terminal to type
//! it, no `--yes` to read it from standard input, or no key -- `journal
//! verify` waits on nobody: it does what can be done without it, as `ledger
//! list` does, and says that what it read is not held to the vault's trust,
//! no verdict. What is done without it is the log read as the tree its head
//! names, every entry proven in it and judged against the register
//! ([`Replica::unheld`]); whose the head is, and that the ledger was not put
//! back, it cannot say.
//!
//! **That a ledger was begun is the vault's to say, as the register's is**
//! (D-20261225-0413-3): where the vault keeps [`SEED`], a replica not there
//! -- or its log not there -- is a ledger lost ([`Lost`]), refused, never
//! one the project does not keep; where it keeps none and no replica is
//! there, the project never began one, and is told so plainly; a replica
//! there that the vault keeps no seed for is trusted by nothing, and
//! refused ([`Unseeded`]). `journal verify` reads that from the vault it
//! opened, whose seal a vault with a name edited out breaks, and refuses it;
//! `ledger list`, which opens none, from the names a vault keeps in the
//! clear -- and where those keep no [`SEED`] and no replica is there, it
//! says that it cannot tell a ledger never begun from a name taken out, and
//! that `journal verify` tells. The ledger's writer (roadmap M9.16, M9.43)
//! keeps the seed, the origin and the empty ledger's checkpoint in the vault
//! as it begins the replica, in an order a run cut short finishes, as the
//! register's writer does with [`crate::register::BEGUN`], and the head it
//! signed after every append.
//!
//! **An entry set aside is named, never a verdict** (the coordinator's
//! ruling of 2026-12-29, option B): one that names a register head beyond
//! the register held here -- the register here lags, or who signed it is
//! unknown here -- or that depends on one such stops neither the judging of
//! the entries after it nor the writer. Both commands count and name them,
//! and exit 3 for them, no verdict.
//!
//! What this does not hold against is the register's too, said, not
//! hidden: whoever can write the vault's file as well as the replica can
//! put back an older vault and an older replica together, which the
//! highest checkpoint held then does not tell apart, take both away, an
//! entry's name with them, or put in a vault of their own made for the
//! administrators' public keys, which anyone has. And the seed of the
//! ledger's checkpoint key is one for the project, shared by every
//! administrator the vault is encrypted to, and cannot be rotated yet: one
//! removed who kept a copy of the vault can sign checkpoints every replica
//! takes until its rotation is built (block keykinds). An entry its actor
//! signs and the register judges: one removed signs an entry that holds
//! only dated by the day after the removal, and only until an entry names
//! a register head that holds the removal (decision 0349's day between).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context as _, Error};
use atomos_ledger::key::{Composite, Verifier};
use atomos_ledger::log;
use atomos_output::Output;
use atomos_project_ledger::replica::{self, ENDING, Replica, Trust};
use atomos_project_ledger::verify::{Accepted, Aside, Waiting};
use atomos_vault::project::Vault;

use crate::command_line::arguments::Ledgers;
use crate::journal::Verdict;
use crate::reading;
use crate::scan::INCOMPLETE;
use crate::vault::{self, Asking};

/// The entry of the project's vault that keeps the seed of the ledger's
/// checkpoint key, beside the register's ([`crate::register::SEED`]):
/// where the vault keeps it, a ledger was begun, and a replica not there
/// is a ledger lost ([`Lost`]), never one the project does not keep.
pub(crate) const SEED: &str = "ledger_checkpoint";

/// The entry of the project's vault that keeps the origin of the ledger's
/// log, which its checkpoint key is made under and its every checkpoint
/// names -- kept beside the seed, never read from the project's file, which
/// anyone who commits writes.
pub(crate) const ORIGIN: &str = "ledger_checkpoint_origin";

/// The entry of the project's vault that keeps the highest checkpoint of
/// the ledger its writer kept, as its signed note: a replica shorter than
/// it is put back, one whose tree at its size is another a fork.
pub(crate) const HELD: &str = "ledger_checkpoint_held";

/// What `journal verify` and `ledger list` say where what they read is not
/// held to the vault's trust.
const UNHELD: &str = "not held to the vault's trust";

/// Why `journal verify` did not open the vault: it waits on nobody.
const WITHOUT_KEY: &str = "the administrator's key could not be had without waiting: no terminal \
                           to type its passphrase on, no `--yes` to read it from standard input, \
                           or no key";

/// What of a begun ledger is not there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Gone {
    /// The replica's directory.
    Replica,
    /// Its log: the log's store, or its head.
    Log,
}

impl Gone {
    /// It said after the replica's name.
    fn said(self) -> &'static str {
        match self {
            Self::Replica => "is not there",
            Self::Log => "holds no ledger's log -- its store or its head is gone",
        }
    }
}

/// A project ledger the project's vault proves was begun -- it keeps
/// [`SEED`] -- whose replica or log is not there: never read as none, never
/// begun again (the coordinator's ruling of 2026-12-29 on decision 0349,
/// as D-20261225-0413-3 rules the register's).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the project ledger of {project} is lost: {replica} {gone}, and the project's vault {vault} \
     keeps {seed}, so a ledger was begun. Nothing of it is verified until it is put back: put \
     {replica} back whole from the newest copy the project keeps -- its version control, or \
     another copy of its directory; a copy older than the highest checkpoint the vault keeps is \
     refused as put back. No command begins a new ledger in its place",
    project = .project.display(),
    replica = .replica.display(),
    gone = .gone.said(),
    vault = .vault.display(),
    seed = SEED
)]
pub(crate) struct Lost {
    /// The project's file.
    pub(crate) project: PathBuf,
    /// The replica's directory.
    pub(crate) replica: PathBuf,
    /// What of it is not there.
    pub(crate) gone: Gone,
    /// The project's vault, which keeps [`SEED`].
    pub(crate) vault: PathBuf,
}

/// A replica the project's vault keeps no [`SEED`] for: trusted by nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{replica} holds a project ledger the project's vault {vault} keeps no {seed} for: it was \
     begun with another vault, or written by someone else, and nothing of it is trusted until \
     the vault that keeps its {seed} is put back. The replica is held to the vault's trust \
     alone, never to its own directory's",
    replica = .replica.display(),
    vault = .vault.display(),
    seed = SEED
)]
pub(crate) struct Unseeded {
    /// The replica's directory.
    pub(crate) replica: PathBuf,
    /// The project's vault.
    pub(crate) vault: PathBuf,
}

/// A vault that keeps [`SEED`] and not all else the replica is held to.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{vault} keeps {seed} and no {missing}: what the ledger's replica is held to is incomplete, \
     and no replica is taken without it, as one put back or rewritten would pass",
    vault = .vault.display(),
    seed = SEED
)]
pub(crate) struct Incomplete {
    /// The project's vault.
    pub(crate) vault: PathBuf,
    /// The entry it lacks: [`ORIGIN`] or [`HELD`].
    pub(crate) missing: &'static str,
}

/// What can be told of a project's ledger without its vault's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Seen {
    /// Whether the project's vault is there.
    vault: bool,
    /// Whether its names, which a vault keeps in the clear, name [`SEED`].
    seeded: bool,
    /// Whether the replica's directory is there.
    replica: bool,
}

/// What can be told of the ledger of the project whose file is `project`
/// without its vault's key.
///
/// # Errors
///
/// A vault or a replica whose presence cannot be told, or a vault that is
/// there and does not read.
fn seen(project: &Path) -> Result<Seen, Error> {
    let path = vault::beside(project);
    let vault = path
        .try_exists()
        .with_context(|| format!("looking for {}, the project's vault", path.display()))?;
    let seeded = vault && vault::names(&path)?.iter().any(|name| name == SEED);
    let root = replica_of(project);
    let replica = root.try_exists().with_context(|| {
        format!(
            "looking for {}, the project ledger's replica",
            root.display()
        )
    })?;
    Ok(Seen {
        vault,
        seeded,
        replica,
    })
}

/// `atomos ledger <verb>`: what it exits with -- 3 where an entry is set
/// aside, or where it cannot tell whether a ledger was begun. It opens no
/// vault and asks nothing: what it reads is not held to the vault's trust,
/// and it says so, naming `atomos journal verify`, which holds it.
///
/// # Errors
///
/// [`Lost`], [`Unseeded`], a project's file, register or replica that does
/// not read, and a replica that does not hold.
pub(crate) fn command(what: &Ledgers, output: &Output) -> Result<ExitCode, Error> {
    let Ledgers::List { project } = what;
    let project = reading::found(project.as_deref())?;
    let root = replica_of(&project);
    let seen = seen(&project)?;
    if !seen.seeded && !seen.replica {
        anyhow::ensure!(
            seen.vault,
            "{} keeps no ledger: {} is not there, and the project keeps no vault. The project's \
             publications and its vault's writes are entries of it once publishing for teams and \
             the project's store write them (roadmap M9.16, M9.43)",
            project.display(),
            root.display()
        );
        atomos_output::answer(&format!(
            "{}. `atomos journal verify` tells.\n",
            untold(&project)
        ));
        return Ok(ExitCode::from(INCOMPLETE));
    }
    let replica = unheld(&project, seen, output)?;
    let replica = replica.with_context(|| format!("{} does not verify", root.display()))?;
    atomos_output::answer(&listed(&root, &replica));
    Ok(if replica.aside().is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(INCOMPLETE)
    })
}

/// What is said where the project whose file is `project` keeps a vault
/// whose names keep no [`SEED`] and no replica is there, and its key is not
/// at hand: what tells it apart is said after it.
fn untold(project: &Path) -> String {
    format!(
        "whether {} began a project ledger cannot be told without the administrator's key: its \
         replica is not there, and the names its vault keeps in the clear keep no {SEED} -- a \
         ledger never begun, or the name taken out of the vault, which only the opened vault \
         tells apart",
        project.display()
    )
}

/// The replica of the project whose file is `project`, read without the
/// vault's key ([`Replica::unheld`]), where `seen` says a ledger was
/// begun and its replica is there: the inner result the replica's own,
/// what of the ledger is lost an error of the outer.
///
/// # Errors
///
/// [`Lost`] and [`Unseeded`] as `seen` and the replica say them, and a
/// register that does not read.
fn unheld(
    project: &Path,
    seen: Seen,
    output: &Output,
) -> Result<Result<Replica, replica::Error>, Error> {
    let root = replica_of(project);
    match (seen.seeded, seen.replica) {
        (true, false) => return Err(lost(project, Gone::Replica)),
        (false, _) => {
            return Err(Error::from(Unseeded {
                replica: root,
                vault: vault::beside(project),
            }));
        }
        (true, true) => {}
    }
    let register = crate::register::held(project, output)?;
    let origin = replica::origin(register.register.project());
    match Replica::unheld(&root, &origin, register) {
        Err(replica::Error::Absent { .. }) => Err(lost(project, Gone::Log)),
        read => Ok(read),
    }
}

/// [`Lost`], of the project whose file is `project`, `gone` not there.
fn lost(project: &Path, gone: Gone) -> Error {
    Error::from(Lost {
        project: project.to_owned(),
        replica: replica_of(project),
        gone,
        vault: vault::beside(project),
    })
}

/// The project ledger's part of `atomos journal verify`, of the project
/// whose file is `project`: the vault opened as `asking` asks -- once --
/// where the administrator's key can be had without waiting on nobody
/// ([`Asking::can_open`]), and the replica held to the trust it keeps; the
/// whole ledger verified and what it holds said ([`Verdict::Holds`]); a
/// ledger that does not hold -- an entry refused, a replica whose head is
/// not the trusted log's, a ledger put back or forked, a tile of it gone --
/// said as the refusal it is ([`Verdict::Fails`], the exit of a signature
/// that does not verify); and no verdict where the project never began one,
/// where an entry is set aside (decision 0379 item 8), or where the vault
/// could not be opened, what was read then said to be not held to its
/// trust.
///
/// # Errors
///
/// [`Lost`], [`Unseeded`], [`Incomplete`], a vault that does not open --
/// its seal broken among them -- and a replica, a vault or a register that
/// cannot be read.
pub(crate) fn verdict(project: &Path, asking: &Asking, output: &Output) -> Result<Verdict, Error> {
    let opening = asking.can_open().then_some(|| {
        vault::asked_for_opening(project, asking)?;
        vault::opened(project, asking)
    });
    judged(project, opening, output)
}

/// [`verdict`], the vault opened by `opening` -- at most once, as its type
/// says -- or, where it is none, not opened.
///
/// # Errors
///
/// As [`verdict`].
fn judged(
    project: &Path,
    opening: Option<impl FnOnce() -> Result<Vault, Error>>,
    output: &Output,
) -> Result<Verdict, Error> {
    let seen = seen(project)?;
    let root = replica_of(project);
    let never = || {
        output.note(&format!(
            "{} keeps no project ledger yet, so nothing of it can be verified",
            project.display()
        ));
        Ok(Verdict::Unverifiable)
    };
    if !seen.vault && !seen.replica {
        return never();
    }
    let Some(open) = opening.filter(|_| seen.vault) else {
        if !seen.seeded && !seen.replica {
            output.note(&format!(
                "{}; {UNHELD} -- {WITHOUT_KEY}. Asked at a terminal, or with the passphrase on \
                 standard input under `--yes`, it tells",
                untold(project)
            ));
            return Ok(Verdict::Unverifiable);
        }
        let read = unheld(project, seen, output)?;
        output.note(&format!(
            "{}: {UNHELD} -- {WITHOUT_KEY}. Whose its head is, and that it was not put back, is \
             not verified; what was verified is its log, its entries and the register",
            root.display()
        ));
        return said(&root, read, false, output).map(|verdict| verdict.max(Verdict::Unverifiable));
    };
    let opened = open()?;
    match (opened.holds(SEED), seen.replica) {
        (false, false) => never(),
        (false, true) => Err(Error::from(Unseeded {
            replica: root,
            vault: vault::beside(project),
        })),
        (true, false) => Err(lost(project, Gone::Replica)),
        (true, true) => {
            let register = crate::register::held(project, output)?;
            let trust = trust(&opened, &vault::beside(project))?;
            match Replica::open(&root, &trust, register) {
                Err(replica::Error::Absent { .. }) => Err(lost(project, Gone::Log)),
                read => said(&root, read, true, output),
            }
        }
    }
}

/// The verdict on the replica in `root` as `read` reads it, `held` to the
/// vault's trust or not, said: what it holds, or why it does not hold.
///
/// # Errors
///
/// A replica that could not be read.
fn said(
    root: &Path,
    read: Result<Replica, replica::Error>,
    held: bool,
    output: &Output,
) -> Result<Verdict, Error> {
    match read {
        Ok(replica) => {
            atomos_output::answer(&verified(root, &replica, held));
            if replica.aside().is_empty() {
                return Ok(Verdict::Holds);
            }
            output.note(&aside(replica.aside()));
            Ok(Verdict::Unverifiable)
        }
        Err(refused) if does_not_hold(&refused) => {
            output.error(&format!(
                "{} does not hold: {}",
                root.display(),
                atomos_error::said(&refused)
            ));
            Ok(Verdict::Fails)
        }
        Err(other) => {
            Err(Error::new(other).context(format!("{} could not be read", root.display())))
        }
    }
}

/// The text the project's vault `opened`, at `path`, keeps as `name`.
///
/// # Errors
///
/// [`Incomplete`] where it keeps none, and an entry that does not open or
/// is no text.
fn text(opened: &Vault, name: &'static str, path: &Path) -> Result<String, Error> {
    if !opened.holds(name) {
        return Err(Error::from(Incomplete {
            vault: path.to_owned(),
            missing: name,
        }));
    }
    let held = opened.get(name)?;
    Ok(std::str::from_utf8(held.expose_secret())
        .with_context(|| format!("{name} in {} is no text", path.display()))?
        .to_owned())
}

/// The trust the project's vault `opened`, at `path`, keeps of the ledger:
/// the ledger's checkpoint key made from [`SEED`] under [`ORIGIN`], and the
/// highest checkpoint kept, [`HELD`].
///
/// # Errors
///
/// A seed that is none, [`Incomplete`], and an origin under which no key
/// is made.
fn trust(opened: &Vault, path: &Path) -> Result<Trust, Error> {
    let seed = crate::register::seed_of(opened, SEED, path)?;
    let origin = text(opened, ORIGIN, path)?;
    let verifier = Composite::new(&origin, &seed)
        .and_then(|signer| Verifier::of(&signer))
        .with_context(|| format!("making the ledger's checkpoint key under {origin:?}"))?;
    Ok(Trust {
        origin,
        keys: vec![verifier],
        held: text(opened, HELD, path)?,
    })
}

/// Whether `error` says that the replica's bytes were read and do not
/// verify -- an entry refused, a head not the trusted log's, the ledger put
/// back or forked, a checkpoint that is not what was signed, a tile or a
/// bundle the head covers that is not what was signed or not there --
/// rather than that they could not be read: a verdict, not a fault.
fn does_not_hold(error: &replica::Error) -> bool {
    matches!(
        error,
        replica::Error::Refused(_)
            | replica::Error::Untrusted(_)
            | replica::Error::Rollback { .. }
            | replica::Error::Fork { .. }
            | replica::Error::Held { .. }
            | replica::Error::Log(
                log::Error::Head(_)
                    | log::Error::Text
                    | log::Error::Absent { .. }
                    | log::Error::Tile { .. }
                    | log::Error::Bundle { .. }
                    | log::Error::Width { .. }
                    | log::Error::Mismatch { .. }
            )
    )
}

/// The entries set aside, `aside`, counted and named: each run of them
/// that waits for one reason one line, by its positions.
fn aside(set: &[Aside]) -> String {
    let mut text = format!(
        "{} set aside, no verdict on {} yet (the coordinator's ruling of 2026-12-29 on decision \
         0349):",
        entries(set.len() as u64),
        if set.len() == 1 { "it" } else { "them" }
    );
    let mut runs: Vec<(u64, u64, Waiting)> = Vec::new();
    for one in set {
        match runs.last_mut() {
            Some((_, last, waiting))
                if *last + 1 == one.position && same(*waiting, one.waiting) =>
            {
                *last = one.position;
                *waiting = one.waiting;
            }
            _ => runs.push((one.position, one.position, one.waiting)),
        }
    }
    for (first, last, waiting) in runs {
        let named = if first == last {
            format!("entry {first}")
        } else {
            format!("entries {first} to {last}")
        };
        let why = match waiting {
            Waiting::Unknown { held, .. } => format!(
                "not judged: who signed it is unknown here -- it names a register head beyond \
                 the {} held here, and at that head, once the register here holds it, a signer \
                 still unknown is refused",
                acts(held)
            ),
            Waiting::Lag { named, held } => format!(
                "not judged yet: it names the register at {}, and the register here holds {} -- \
                 judged once the register here holds that head (decision 0379 item 8)",
                acts(named),
                acts(held)
            ),
            Waiting::Unentitled { named, held } => format!(
                "not judged yet: its signer is known, but without the right at the head held \
                 here, {} -- it names the register at {}, and is judged there once the register \
                 here holds that head",
                acts(held),
                acts(named)
            ),
            Waiting::Suspended { named, held } => format!(
                "not judged yet: its signer is known, but suspended at the head held here, {} -- \
                 it names the register at {}, and is judged there once the register here holds \
                 that head",
                acts(held),
                acts(named)
            ),
            Waiting::On { entry } => {
                format!("not judged yet: it depends on entry {entry}, which is set aside")
            }
        };
        let _ = write!(text, "\n  {named}: {why}");
    }
    text
}

/// Whether `one` and `other` wait for one reason, as [`aside`] runs them:
/// the same kind, and where they wait for a lag or a signer known here, on
/// the same head named and the same register here.
fn same(one: Waiting, other: Waiting) -> bool {
    match (one, other) {
        (Waiting::Unknown { held, .. }, Waiting::Unknown { held: other, .. }) => held == other,
        (
            Waiting::Lag { named, held },
            Waiting::Lag {
                named: next,
                held: other,
            },
        )
        | (
            Waiting::Unentitled { named, held },
            Waiting::Unentitled {
                named: next,
                held: other,
            },
        )
        | (
            Waiting::Suspended { named, held },
            Waiting::Suspended {
                named: next,
                held: other,
            },
        ) => named == next && held == other,
        (Waiting::On { .. }, Waiting::On { .. }) => true,
        _ => false,
    }
}

/// The replica of the project whose file is `project`: beside it, its
/// ending [`ENDING`].
pub(crate) fn replica_of(project: &Path) -> PathBuf {
    crate::program::beside(project, ENDING)
}

/// One entry's lines: its position, day, kind and digest, the register's
/// head it was judged against, then its actor, who alone signed it
/// (D-20261227-1912), by the register's opaque id of the person.
fn entry(accepted: &Accepted) -> String {
    format!(
        "{} {} {} {}\n  judged against the register at {}\n  by the person {}\n",
        accepted.position,
        accepted.entry.day,
        accepted.entry.kind(),
        accepted.digest,
        acts(accepted.entry.register.size),
        accepted.actor
    )
}

/// `count` entries, said as a person counts them.
fn entries(count: u64) -> String {
    if count == 1 {
        "1 entry".to_owned()
    } else {
        format!("{count} entries")
    }
}

/// `count` acts of the register, said as a person counts them.
fn acts(count: u64) -> String {
    if count == 1 {
        "1 act".to_owned()
    } else {
        format!("{count} acts")
    }
}

/// `atomos ledger list`: the replica's heading, then every entry judged in
/// order, the entries set aside, and that none of it is held to the vault's
/// trust.
fn listed(root: &Path, replica: &Replica) -> String {
    let mut text = format!(
        "The project ledger in {}: {}, each verified where it stands (decision 0349).\n",
        root.display(),
        entries(replica.entries().len() as u64)
    );
    for accepted in replica.entries() {
        text.push_str(&entry(accepted));
    }
    if !replica.aside().is_empty() {
        let _ = writeln!(text, "And {}", aside(replica.aside()));
    }
    let _ = writeln!(text, "{UNHELD}; `atomos journal verify` does that.");
    text
}

/// The ledger's part of `atomos journal verify`: the checkpoint verified,
/// `held` to the vault's trust or not, the register it was judged against,
/// then what the ledger says of the project at the last entry judged.
fn verified(root: &Path, replica: &Replica, held: bool) -> String {
    let checkpoint = replica.checkpoint();
    let state = replica.state();
    let register = &state.register().checkpoint;
    let set = replica.aside().len() as u64;
    let (verdict, verified) = match (set, held) {
        (0, true) => ("holds", "each verified where it stands".to_owned()),
        (0, false) => (
            "is verified without the vault's key",
            "each verified where it stands".to_owned(),
        ),
        _ => (
            "is verified in part",
            format!(
                "{} of them verified where they stand, {} set aside",
                entries(replica.entries().len() as u64),
                entries(set)
            ),
        ),
    };
    let trusted = if held {
        "and the checkpoint the one verified last or an extension of it"
    } else {
        "and the checkpoint not held to the vault's trust"
    };
    let mut text = format!(
        "The project ledger in {} {verdict}: {}, {verified}, the tree's root {} the \
         checkpoint's, {trusted} (decision 0349).\n",
        root.display(),
        entries(checkpoint.size),
        atomos_hexadecimal::encode(checkpoint.root)
    );
    let last = if replica.entries().is_empty() {
        "no entry was judged against it yet".to_owned()
    } else {
        format!(
            "the last entry judged was judged against the register at {}",
            acts(state.named())
        )
    };
    let _ = writeln!(
        text,
        "Who may sign is the admission register's (decision 0379): {last}, and the register \
         here holds {}, its root {}.",
        acts(register.size),
        atomos_hexadecimal::encode(register.root)
    );
    match state.published() {
        Some(version) => {
            let _ = writeln!(text, "The version published: {version}.");
        }
        None => text.push_str("No version was published.\n"),
    }
    text
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use atomos_brake::limits::Limits;
    use atomos_ledger::key::{Composite, Verifier};
    use atomos_output::Output;
    use atomos_project_ledger::entry::{Body, Entry};
    use atomos_project_ledger::kind::Kind;
    use atomos_project_ledger::replica::{Replica, Writer};
    use atomos_project_ledger::verify::{Aside, Waiting};
    use atomos_register::act::{Act, ActId, Body as Acted, Kind as Acting, Person};
    use atomos_register::checkpoint::origin;
    use atomos_register::identity::Subject;
    use atomos_register::kept::{Kept, Read};
    use atomos_secret::{Buffer, Key};
    use atomos_statement::{Digest, Field, Signed};
    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::administrator::rights::Grants;

    use super::{
        Gone, HELD, Incomplete, Lost, ORIGIN, SEED, Unseeded, command, judged, listed, replica_of,
        seen, trust, unheld, verdict, verified,
    };
    use crate::command_line::arguments::{JournalVerifyArguments, Journals, Ledgers};
    use crate::journal::{self, DOES_NOT_HOLD, Verdict};
    use crate::scan::INCOMPLETE;
    use crate::vault::{self, Asking};

    /// The tests' project file, with the machines it names.
    const PROJECT: &str = "name: office\nsites:\n  - name: berlin\n    timezone: \
                           Europe/Berlin\nmachines:\n  - name: gw\n    instances: one\n";

    /// The noon of 2026-12-20, when the register's acts are logged.
    const LOGGED: u64 = 1_797_768_000_000;

    /// The seed of the ledger's checkpoint key the tests' vaults keep.
    const LEDGER_SEED: [u8; 32] = [1; 32];

    /// The seed of the register's checkpoint key the tests' vaults keep.
    const REGISTER_SEED: [u8; 32] = [2; 32];

    /// What the list's last line says: that it read no vault.
    const UNHELD_LINE: &str = "not held to the vault's trust; `atomos journal verify` does that.";

    /// No vault opened: what `journal verify` is given where the key cannot
    /// be had without waiting.
    const UNOPENED: Option<fn() -> Result<atomos_vault::project::Vault, anyhow::Error>> = None;

    /// A project in `directory` and the key of Anna, who administers it:
    /// its file, Anna's register beside it -- her key granted `full`, the
    /// recovery key named -- a replica begun with the seed of its key and
    /// its empty checkpoint kept in the project's vault, which is Anna's and
    /// keeps the register's seed as the tool does, and, where `whole`, Ben
    /// granted `full` too -- the register as it stood before kept in
    /// [`before`] -- and a version proposed by Anna, published by Ben, and
    /// an incident Anna closed, each by its actor alone, the replica's head
    /// kept in the vault after them.
    fn project(directory: &Path, whole: bool) -> (PathBuf, PrivateKey) {
        let file = directory.join(atomos_config::project::FILE);
        fs::write(&file, PROJECT).expect("a project's file");
        fs::write(directory.join("gw.atomos.yaml"), "# gw\n").expect("a machine");
        atomos_config::recommended::write(directory).expect("its choices written");
        let root = crate::register::directory(&file);
        let checkpoints =
            Composite::new(&origin("office"), &Key::new(Box::new(REGISTER_SEED))).expect("a key");
        let verifier = Verifier::of(&checkpoints).expect("its verifier").write();
        let mut kept = Kept::open(&root, checkpoints, "office").expect("the register");
        fs::write(
            root.join(crate::register::VERIFIER),
            format!("{verifier}\n"),
        )
        .expect("its verifier");
        let (anna, ben, recovery) = (key(), key(), key());
        let mut log = |kind, key: &PrivateKey, body, signer: &PrivateKey| {
            let about = kept.register().key_id(&key.public().expect("a key"));
            let act = Act {
                project: "office".to_owned(),
                kind,
                id: ActId::new().expect("an id"),
                subject: Subject::Administrator,
                about,
                body,
            };
            let signed = act.signed(signer).expect("signed");
            kept.offer(signed, LOGGED, &Limits::default())
                .expect("logged");
        };
        let granted = |person, key: &PrivateKey| Acted::Grant {
            person,
            key: key.public().expect("a key"),
            seeded: atomos_vault::administrator::seed::Seed::generate()
                .expect("a seed")
                .identity()
                .and_then(|identity| identity.public())
                .expect("its keys"),
            expires: "2099-12-31".parse().expect("a day"),
            rights: Grants::full().into(),
        };
        log(Acting::Grant, &anna, granted(Person([1; 16]), &anna), &anna);
        log(
            Acting::Recovery,
            &recovery,
            Acted::Recovery(recovery.public().expect("a key")),
            &anna,
        );
        if whole {
            copied(&root, &before(directory));
            log(
                Acting::Grant,
                &ben,
                granted(Person([2; 16]), &ben),
                &recovery,
            );
        }
        let read = kept.read().clone();
        let mut writer = Writer::create(
            &replica_of(&file),
            "atomos-project/office",
            signer(),
            read,
            atomos_vault::administrator::Day::today(),
        )
        .expect("made");
        if whole {
            let version = appended(
                &mut writer,
                Body::Version {
                    parent: None,
                    tree: Digest::of("atomos test", b"a tree"),
                    message: "a version".to_owned(),
                },
                &anna,
            );
            let plan = Digest::of("atomos test", b"a plan");
            appended(&mut writer, Body::Publish { version, plan }, &ben);
            let closed = Body::Fields {
                kind: Kind::IncidentClose,
                fields: vec![Field::new("why", "a false alarm").expect("a field")],
            };
            appended(&mut writer, closed, &anna);
        }
        // The vault Anna's, laid down through its one writer, the guard,
        // keeping what the register's and the ledger's writers keep in it.
        let mut made = atomos_vault::project::Vault::create(&[anna.public().expect("public")])
            .expect("a vault");
        made.anchored(&vault::anchor_now(&file).expect("an anchor"))
            .expect("anchored");
        for (name, value) in [
            (crate::register::SEED, &REGISTER_SEED[..]),
            (SEED, &LEDGER_SEED[..]),
            (ORIGIN, b"atomos-project/office"),
            (HELD, writer.note().as_bytes()),
        ] {
            made.put_generated(name, &Buffer::from(value)).expect("put");
        }
        let mut guard = vault::Guard::taken(&file).expect("taken");
        guard.write_anew(&made).expect("written");
        (file, anna)
    }

    /// Where [`project`] keeps the register of the project in `directory`
    /// as it stood before Ben was granted: two acts, a genuine register of
    /// the same key.
    fn before(directory: &Path) -> PathBuf {
        directory.join("register-before")
    }

    /// The register of the project whose file is `file`, in `directory`,
    /// put back from the copy made before Ben was granted, as a register
    /// restored from a backup is.
    fn put_back(file: &Path, directory: &Path) {
        let root = crate::register::directory(file);
        fs::remove_dir_all(&root).expect("taken away");
        copied(&before(directory), &root);
    }

    /// Every file under `from` copied to `to`.
    fn copied(from: &Path, to: &Path) {
        fs::create_dir_all(to).expect("a directory");
        for item in fs::read_dir(from).expect("a directory") {
            let item = item.expect("an item");
            let target = to.join(item.file_name());
            if item.file_type().expect("a type").is_dir() {
                copied(&item.path(), &target);
            } else {
                fs::copy(item.path(), target).expect("copied");
            }
        }
    }

    /// The ledger's checkpoint key the tests' vaults keep the seed of.
    fn signer() -> Composite {
        Composite::new("atomos-project/office", &Key::new(Box::new(LEDGER_SEED)))
            .expect("a composite key")
    }

    /// What opens the vault with `anna`'s key, nobody asked.
    fn asking(anna: &PrivateKey) -> Asking {
        Asking::holding(anna.clone())
    }

    /// The vault of the project whose file is `file`, opened by `anna`, with
    /// `change` made to it and written.
    fn changed(
        file: &Path,
        anna: &PrivateKey,
        change: impl FnOnce(&mut atomos_vault::project::Vault),
    ) {
        let mut guard = vault::Guard::taken(file).expect("taken");
        let mut opened = guard.opened_with(anna).expect("opened");
        change(&mut opened);
        guard.write(&opened).expect("written");
    }

    /// `note` kept as the highest checkpoint held in the vault of the
    /// project whose file is `file`, opened with `anna`'s key.
    fn hold(file: &Path, anna: &PrivateKey, note: &str) {
        changed(file, anna, |opened| {
            opened
                .put_generated(HELD, &Buffer::from(note.as_bytes()))
                .expect("put");
        });
    }

    /// The replica of the project whose file is `file` held to the trust
    /// its vault keeps, opened by `anna`, judged against `register`.
    fn opened(
        file: &Path,
        anna: &PrivateKey,
        register: Read,
    ) -> Result<Replica, atomos_project_ledger::replica::Error> {
        let vault = vault::opened_with(file, anna).expect("the vault");
        let trust = trust(&vault, &vault::beside(file)).expect("its trust");
        Replica::open(&replica_of(file), &trust, register)
    }

    /// A new key.
    fn key() -> PrivateKey {
        PrivateKey::generate().expect("a key")
    }

    /// `body` appended at the writer's head, signed by `actor`: its digest.
    fn appended(writer: &mut Writer<Composite>, body: Body, actor: &PrivateKey) -> Digest {
        let entry = Entry {
            day: "2026-12-24".parse().expect("a day"),
            after: writer.state().seen(),
            register: writer.state().register_head(),
            body,
        };
        let signed = Signed::made(entry.statement().expect("a statement"), actor).expect("signed");
        writer.append(&signed.bytes()).expect("appended").digest
    }

    /// The register the project whose file is `file` keeps.
    fn held(file: &Path) -> Read {
        crate::register::held(file, &Output::kept(false).0).expect("the register")
    }

    /// `atomos ledger list` of the project in `directory`.
    fn list(directory: &Path) -> Result<ExitCode, anyhow::Error> {
        command(
            &Ledgers::List {
                project: Some(directory.to_owned()),
            },
            &Output::kept(false).0,
        )
    }

    /// The vault's file with every line of an entry named `prefix` taken
    /// out by hand: its names in the clear lack them, and its seal no
    /// longer holds.
    fn edited_out(file: &Path, prefix: &str) {
        let path = vault::beside(file);
        let text = fs::read_to_string(&path).expect("the vault");
        let mut kept = String::new();
        for line in text.lines().filter(|line| !line.starts_with(prefix)) {
            kept.push_str(line);
            kept.push('\n');
        }
        assert_ne!(kept, text);
        fs::write(&path, kept).expect("edited");
    }

    #[test]
    fn the_list_says_every_entry_in_order_with_the_register_and_who_signed_it() {
        // Technique: example; oracle: research `project-store.md` §6.14 --
        // `ledger list`, "the acts" -- each by its position, day, kind,
        // digest, the register's head it was judged against, and its actor
        // -- and the coordinator's ruling of 2026-12-29: one line says that
        // none of it is held to the vault's trust.
        let directory = tempfile::tempdir().expect("a directory");
        let (file, _) = project(directory.path(), true);
        let replica = unheld(&file, seen(&file).expect("seen"), &Output::kept(false).0)
            .expect("begun")
            .expect("it reads");
        let text = listed(&replica_of(&file), &replica);
        let lines: Vec<&str> = text.lines().collect();
        assert!(
            lines[0].ends_with("3 entries, each verified where it stands (decision 0349)."),
            "{text}"
        );
        assert!(
            lines[1].starts_with("0 2026-12-24 version sha512:"),
            "{text}"
        );
        assert_eq!(
            lines[2], "  judged against the register at 3 acts",
            "{text}"
        );
        assert_eq!(
            lines[3],
            format!("  by the person {}", Person([1; 16])),
            "{text}"
        );
        assert_eq!(
            lines[6],
            format!("  by the person {}", Person([2; 16])),
            "{text}"
        );
        assert!(
            lines[4].starts_with("1 2026-12-24 publish sha512:"),
            "{text}"
        );
        assert!(
            text.contains("\n2 2026-12-24 incident.close sha512:"),
            "{text}"
        );
        assert_eq!(
            lines[9],
            format!("  by the person {}", Person([1; 16])),
            "{text}"
        );
        assert_eq!(lines[10], UNHELD_LINE, "{text}");
        assert_eq!(lines.len(), 11, "{text}");
    }

    #[test]
    fn verify_says_the_checkpoint_the_register_and_the_version_published() {
        // Technique: example; oracle: research `project-store.md` §6.14 --
        // "verify the whole ledger", `atomos journal verify`'s part -- and
        // decision 0379, whose register says who may sign.
        let directory = tempfile::tempdir().expect("a directory");
        let (file, anna) = project(directory.path(), true);
        let replica = opened(&file, &anna, held(&file)).expect("it opens");
        let text = verified(&replica_of(&file), &replica, true);
        assert!(
            text.contains(
                "holds: 3 entries, each verified where it stands, the tree's root "
            ) && text.contains(
                " the checkpoint's, and the checkpoint the one verified last or an extension of \
                 it (decision 0349)."
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "the last entry judged was judged against the register at 3 acts, and the \
                 register here holds 3 acts, its root "
            ),
            "{text}"
        );
        assert!(text.contains("The version published: sha512:"), "{text}");
        // Read without the vault's key: said so.
        let text = verified(&replica_of(&file), &replica, false);
        assert!(
            text.contains("is verified without the vault's key: 3 entries")
                && text.contains("and the checkpoint not held to the vault's trust"),
            "{text}"
        );
        let alone = tempfile::tempdir().expect("a directory");
        let (file, anna) = project(alone.path(), false);
        let text = verified(
            &replica_of(&file),
            &opened(&file, &anna, held(&file)).expect("it opens"),
            true,
        );
        assert!(text.contains("holds: 0 entries, each verified"), "{text}");
        assert!(
            text.contains("no entry was judged against it yet, and the register here"),
            "{text}"
        );
        assert!(text.contains("the register here holds 2 acts"), "{text}");
        assert!(text.contains("No version was published."), "{text}");
        assert_eq!(super::entries(1), "1 entry");
        assert_eq!(super::acts(1), "1 act");
    }

    #[test]
    fn the_list_and_the_verdict_read_the_project_named_and_write_nothing() {
        // Technique: example through each entry the command line calls;
        // oracle: CLI-010 -- `list` and `journal verify` change no state --
        // and decision 0075's exits: a ledger that holds is a verdict, a
        // project that never began one has none, said plainly.
        let directory = tempfile::tempdir().expect("a directory");
        let (file, anna) = project(directory.path(), true);
        let before = fs::read(vault::beside(&file)).expect("kept");
        assert_eq!(list(directory.path()).expect("it says"), ExitCode::SUCCESS);
        let output = Output::new(false);
        assert_eq!(
            verdict(&file, &asking(&anna), &output).expect("it holds"),
            Verdict::Holds
        );
        assert_eq!(fs::read(vault::beside(&file)).expect("kept"), before);
        let none = tempfile::tempdir().expect("a directory");
        let file = none.path().join(atomos_config::project::FILE);
        fs::write(&file, PROJECT).expect("a project's file");
        let (output, kept) = Output::kept(false);
        assert_eq!(
            verdict(&file, &Asking::new(true), &output).expect("no ledger"),
            Verdict::Unverifiable
        );
        assert!(
            kept.status()
                .contains("keeps no project ledger yet, so nothing of it can be verified"),
            "{}",
            kept.status()
        );
        let said = atomos_error::said(list(none.path()).expect_err("no ledger").as_ref());
        assert!(said.contains("keeps no ledger"), "{said}");
    }

    #[test]
    fn a_deleted_replica_of_a_ledger_begun_is_lost_and_refused() {
        // Breaker of the security finding 3 of 2026-12-29: a replica's
        // directory not there was read as a project that keeps no ledger
        // yet, with no record that one was begun. Technique: state
        // transition (begun, deleted); oracle: the coordinator's ruling of
        // 2026-12-29 on decision 0349 -- that a ledger was begun is the
        // vault's to say, as the register's is (D-20261225-0413-3): its
        // replica gone after that is refused, to `journal verify` and to
        // `ledger list`, never the friendly sentence.
        let directory = tempfile::tempdir().expect("a directory");
        let (file, anna) = project(directory.path(), true);
        fs::remove_dir_all(replica_of(&file)).expect("deleted");
        let (output, kept) = Output::kept(false);
        let refused = verdict(&file, &asking(&anna), &output).expect_err("lost");
        let lost = refused.downcast_ref::<Lost>().expect("lost");
        assert_eq!(
            (&lost.replica, &lost.vault, lost.gone),
            (&replica_of(&file), &vault::beside(&file), Gone::Replica)
        );
        assert!(
            !kept.status().contains("keeps no project ledger yet"),
            "{}",
            kept.status()
        );
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.contains("is not there, and the project's vault")
                && said.contains("keeps ledger_checkpoint, so a ledger was begun"),
            "{said}"
        );
        for refused in [
            list(directory.path()).expect_err("lost"),
            judged(&file, UNOPENED, &Output::new(false)).expect_err("lost"),
        ] {
            assert!(refused.downcast_ref::<Lost>().is_some(), "{refused:?}");
        }
    }

    #[test]
    fn a_replica_without_its_log_is_lost_and_without_a_tile_does_not_hold() {
        // Breaker of F4 of the review of 05c12a81901: a replica whose log's
        // head or store was gone, or whose tile was, was said as a fault,
        // exit 1, rather than as a ledger lost or one that does not hold.
        // Technique: fault injection (the head, the store, a bundle taken
        // away); oracle: the coordinator's ruling of 2026-12-29 -- while a
        // ledger is begun, a store or a head not there is lost, a tile not
        // there does not hold (exit 4).
        let directory = tempfile::tempdir().expect("a directory");
        let (file, anna) = project(directory.path(), true);
        let store = replica_of(&file).join("ledger");
        let head = store.join("checkpoint");
        let written = fs::read(&head).expect("the head");
        fs::remove_file(&head).expect("gone");
        for refused in [
            verdict(&file, &asking(&anna), &Output::new(false)).expect_err("lost"),
            list(directory.path()).expect_err("lost"),
        ] {
            let lost = refused.downcast_ref::<Lost>().expect("lost");
            assert_eq!(lost.gone, Gone::Log);
            let said = atomos_error::said(refused.as_ref());
            assert!(said.contains("holds no ledger's log"), "{said}");
        }
        fs::write(&head, written).expect("put back");
        let aside = directory.path().join("store-aside");
        copied(&store, &aside);
        fs::remove_dir_all(&store).expect("gone");
        let refused = verdict(&file, &asking(&anna), &Output::new(false)).expect_err("lost");
        assert_eq!(
            refused.downcast_ref::<Lost>().map(|lost| lost.gone),
            Some(Gone::Log)
        );
        copied(&aside, &store);
        assert_eq!(
            verdict(&file, &asking(&anna), &Output::new(false)).expect("put back"),
            Verdict::Holds
        );
        fs::remove_file(store.join("tile/entries/000.p/3")).expect("gone");
        let (output, kept) = Output::kept(false);
        assert_eq!(
            verdict(&file, &asking(&anna), &output).expect("a verdict"),
            Verdict::Fails
        );
        assert!(
            kept.status().contains("does not hold")
                && kept.status().contains("not in the log's store"),
            "{}",
            kept.status()
        );
    }

    #[test]
    fn a_replica_rewritten_with_its_own_key_does_not_hold_and_says_what_differs() {
        // Breaker of the security finding 1 of 2026-12-29 through the
        // command line: whoever rewrote the replica's directory -- a ledger
        // of their own key, empty, put in its place -- replaced the trust
        // and rolled the history back. Technique: error guessing; oracle:
        // the coordinator's ruling of 2026-12-29 on decision 0349 -- the
        // trust is the vault's, and a replica that does not match it is
        // refused with what differs: exit 4, a signature that does not
        // verify (CLI-050).
        let directory = tempfile::tempdir().expect("a directory");
        let (file, anna) = project(directory.path(), true);
        fs::remove_dir_all(replica_of(&file)).expect("rewritten");
        let theirs = Composite::new("atomos-project/office", &Key::new(Box::new([3; 32])))
            .expect("their key");
        drop(
            Writer::create(
                &replica_of(&file),
                "atomos-project/office",
                theirs,
                held(&file),
                atomos_vault::administrator::Day::today(),
            )
            .expect("their own"),
        );
        let (output, kept) = Output::kept(false);
        assert_eq!(
            verdict(&file, &asking(&anna), &output).expect("a verdict"),
            Verdict::Fails
        );
        let said = kept.status();
        let ours = Verifier::of(&signer()).expect("ours");
        assert!(
            said.contains(&format!(
                "and the project's vault trusts the log atomos-project/office signed by \
                 atomos-project/office+{:08x}",
                ours.id()
            )),
            "{said}"
        );
        let refused = opened(&file, &anna, held(&file)).expect_err("not ours");
        assert!(
            atomos_error::said(&refused).contains("holds a head signed by"),
            "{refused:?}"
        );
    }

    #[test]
    fn a_replica_the_vault_keeps_no_seed_or_trust_for_is_trusted_by_nothing() {
        // Technique: equivalence classes (no vault, a vault without the
        // seed, a vault whose seed is no seed, a seed without the origin or
        // the highest checkpoint); oracle: the coordinator's ruling of
        // 2026-12-29 on decision 0349 -- the vault's trust alone, never the
        // directory's, each refusal typed (F8).
        let directory = tempfile::tempdir().expect("a directory");
        let (file, anna) = project(directory.path(), false);
        let path = vault::beside(&file);
        let kept = fs::read(&path).expect("the vault");
        fs::remove_file(&path).expect("taken away");
        let refused = verdict(&file, &asking(&anna), &Output::new(false)).expect_err("no seed");
        assert_eq!(
            refused.downcast_ref::<Unseeded>(),
            Some(&Unseeded {
                replica: replica_of(&file),
                vault: path.clone(),
            })
        );
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.contains("keeps no ledger_checkpoint for: it was begun with another vault"),
            "{said}"
        );
        fs::write(&path, &kept).expect("put back");
        // Laid by hand, held to no copy the guard kept of a vault before.
        vault::written::forgotten(&path);
        changed(&file, &anna, |opened| {
            assert!(opened.remove(SEED));
        });
        let refused = verdict(&file, &asking(&anna), &Output::new(false)).expect_err("no seed");
        assert!(refused.downcast_ref::<Unseeded>().is_some(), "{refused:?}");
        changed(&file, &anna, |opened| {
            opened
                .put_generated(SEED, &Buffer::from(&[1; 5][..]))
                .expect("put");
        });
        let said = atomos_error::said(
            verdict(&file, &asking(&anna), &Output::new(false))
                .expect_err("no seed")
                .as_ref(),
        );
        assert!(said.contains("is no seed of 32 bytes"), "{said}");
        for missing in [ORIGIN, HELD] {
            fs::write(&path, &kept).expect("put back");
            vault::written::forgotten(&path);
            changed(&file, &anna, |opened| {
                assert!(opened.remove(missing));
            });
            let refused =
                verdict(&file, &asking(&anna), &Output::new(false)).expect_err("incomplete");
            assert_eq!(
                refused.downcast_ref::<Incomplete>(),
                Some(&Incomplete {
                    vault: path.clone(),
                    missing,
                })
            );
            let said = atomos_error::said(refused.as_ref());
            assert!(
                said.contains(&format!("keeps ledger_checkpoint and no {missing}")),
                "{said}"
            );
        }
    }

    #[test]
    fn names_edited_out_of_the_vault_and_the_replica_deleted_are_refused() {
        // Breaker of F2 of the review of 05c12a81901: the ledger's names
        // edited out of the vault's file and the replica deleted read as a
        // project that never began a ledger -- exit 3, nothing refused.
        // Technique: error guessing; oracle: the coordinator's ruling of
        // 2026-12-29 -- `journal verify` decides that a ledger was begun
        // from the vault it opened, and refuses a broken seal; `ledger
        // list`, which opens none, says it cannot tell and names `journal
        // verify`.
        let directory = tempfile::tempdir().expect("a directory");
        let (file, anna) = project(directory.path(), true);
        edited_out(&file, "ledger_");
        fs::remove_dir_all(replica_of(&file)).expect("deleted");
        let (output, kept) = Output::kept(false);
        let refused = verdict(&file, &asking(&anna), &output).expect_err("refused");
        assert!(
            !kept.status().contains("keeps no project ledger yet"),
            "{}",
            kept.status()
        );
        let said = atomos_error::said(refused.as_ref());
        assert!(said.contains("opening"), "{said}");
        // Without the key: no verdict, and why.
        let (output, kept) = Output::kept(false);
        assert_eq!(
            judged(&file, UNOPENED, &output).expect("no verdict"),
            Verdict::Unverifiable
        );
        assert!(
            kept.status()
                .contains("cannot be told without the administrator's key")
                && kept.status().contains("not held to the vault's trust -- ")
                && kept.status().contains("Asked at a terminal"),
            "{}",
            kept.status()
        );
        assert_eq!(
            list(directory.path()).expect("no verdict"),
            ExitCode::from(INCOMPLETE)
        );
    }

    #[test]
    fn the_list_asks_nothing_and_verify_without_a_key_waits_on_nobody() {
        // Breaker of the passphrase rule (the coordinator's ruling of
        // 2026-12-29): `ledger list` asked for the administrator key's
        // passphrase, and `journal verify` would wait on standard input
        // with nobody there. Technique: decision table over the key open,
        // its file there, `--yes` and a terminal; oracle: a command that
        // only reads never asks; `journal verify` with no terminal and no
        // key exits 3 with "not held to the vault's trust".
        let directory = tempfile::tempdir().expect("a directory");
        let (file, anna) = project(directory.path(), true);
        // The list takes no asking at all, and opens no vault.
        assert_eq!(list(directory.path()).expect("it says"), ExitCode::SUCCESS);
        let (output, kept) = Output::kept(false);
        assert_eq!(
            judged(&file, UNOPENED, &output).expect("no verdict"),
            Verdict::Unverifiable
        );
        assert!(
            kept.status().contains("not held to the vault's trust"),
            "{}",
            kept.status()
        );
        let nobody = Asking::new(false);
        let script = Asking::new(true);
        for (who, there, terminal, opens) in [
            (&nobody, true, false, false),
            (&nobody, false, true, false),
            (&nobody, false, false, false),
            (&nobody, true, true, true),
            (&script, true, false, true),
            (&script, false, false, false),
            (&asking(&anna), false, false, true),
        ] {
            assert_eq!(
                who.can_open_with(there, terminal),
                opens,
                "{there} {terminal}"
            );
        }
    }

    #[test]
    fn journal_verify_opens_the_vault_once_at_most() {
        // Technique: a counting opener; oracle: the coordinator's ruling of
        // 2026-12-29 -- a command asks the passphrase once, never a second
        // time -- which `judged`'s `FnOnce` holds by its type.
        let directory = tempfile::tempdir().expect("a directory");
        let (file, anna) = project(directory.path(), true);
        let opens = Cell::new(0);
        let opening = || {
            opens.set(opens.get() + 1);
            vault::opened_with(&file, &anna)
        };
        assert_eq!(
            judged(&file, Some(opening), &Output::new(false)).expect("it holds"),
            Verdict::Holds
        );
        assert_eq!(opens.get(), 1);
    }

    #[test]
    fn a_register_put_back_from_before_a_grant_sets_aside_what_it_lacks() {
        // Breaker of F5 of the review of 05c12a81901: the lag was a
        // register taken away, which no tool leaves, rather than a genuine
        // register that lags. Technique: state transition (the register
        // put back from before Ben's grant, then brought back); oracle:
        // decision 0379 item 8 -- a register that lags is said, never a
        // verdict -- and the coordinator's ruling of 2026-12-29, option B:
        // Anna's entries wait for the register, Ben's is not judged, who
        // signed it unknown here; each is named, and none stops the rest.
        let directory = tempfile::tempdir().expect("a directory");
        let (file, anna) = project(directory.path(), true);
        let newest = directory.path().join("register-newest");
        copied(&crate::register::directory(&file), &newest);
        put_back(&file, directory.path());
        let replica = opened(&file, &anna, held(&file)).expect("it opens");
        let (lag, unknown) = (
            Waiting::Lag { named: 3, held: 2 },
            Waiting::Unknown { named: 3, held: 2 },
        );
        assert_eq!(
            replica
                .aside()
                .iter()
                .map(|aside| (aside.position, aside.waiting))
                .collect::<Vec<_>>(),
            [(0, lag), (1, unknown), (2, lag)]
        );
        assert_eq!(replica.entries(), []);
        let text = listed(&replica_of(&file), &replica);
        assert!(
            text.contains(
                "And 3 entries set aside, no verdict on them yet (the coordinator's ruling of \
                 2026-12-29 on decision 0349):\n  entry 0: not judged yet: it names the \
                 register at 3 acts, and the register here holds 2 acts -- judged once the \
                 register here holds that head (decision 0379 item 8)\n  entry 1: not judged: \
                 who signed it is unknown here -- "
            ),
            "{text}"
        );
        let text = verified(&replica_of(&file), &replica, true);
        assert!(
            text.contains(
                "is verified in part: 3 entries, 0 entries of them verified where they stand, \
                 3 entries set aside"
            ),
            "{text}"
        );
        let (output, kept) = Output::kept(false);
        assert_eq!(
            verdict(&file, &asking(&anna), &output).expect("no verdict"),
            Verdict::Unverifiable
        );
        assert!(
            kept.status().contains("3 entries set aside")
                && kept
                    .status()
                    .contains("not judged: who signed it is unknown here"),
            "{}",
            kept.status()
        );
        assert_eq!(
            list(directory.path()).expect("it says"),
            ExitCode::from(INCOMPLETE)
        );
        // The register brought back: every entry holds.
        fs::remove_dir_all(crate::register::directory(&file)).expect("taken away");
        copied(&newest, &crate::register::directory(&file));
        assert_eq!(
            verdict(&file, &asking(&anna), &Output::new(false)).expect("it holds"),
            Verdict::Holds
        );
        // A register that knows nobody: every entry by a signer unknown
        // here, one run.
        let replica = opened(&file, &anna, Read::empty("office")).expect("it opens");
        assert_eq!(
            super::aside(replica.aside()),
            "3 entries set aside, no verdict on them yet (the coordinator's ruling of 2026-12-29 \
             on decision 0349):\n  entries 0 to 2: not judged: who signed it is unknown here -- \
             it names a register head beyond the 0 acts held here, and at that head, once the \
             register here holds it, a signer still unknown is refused"
        );
    }

    #[test]
    fn entries_set_aside_are_named_in_runs_of_one_reason() {
        // Technique: equivalence classes of runs (one entry, a run, a gap,
        // another reason, another head); oracle: the coordinator's ruling
        // of 2026-12-29 -- set-aside entries counted and named, a thousand
        // of them in a line, not a thousand lines.
        let digest = Digest::of("atomos test", b"an entry");
        let at = |position, waiting| Aside {
            position,
            digest,
            waiting,
            signer: "SHA256:a key".to_owned(),
            day: atomos_vault::administrator::Day::at(0),
            settles: 3,
        };
        let unknown = Waiting::Unknown {
            named: u64::MAX,
            held: 2,
        };
        let mut set: Vec<Aside> = (1..=1000).map(|position| at(position, unknown)).collect();
        set.push(at(1001, Waiting::On { entry: 1 }));
        set.push(at(1003, Waiting::On { entry: 1 }));
        set.push(at(1004, Waiting::Lag { named: 3, held: 2 }));
        set.push(at(1005, Waiting::Lag { named: 4, held: 2 }));
        // Signers known here, but without the right or suspended at the
        // head held here (D-20261231-0250): a run of each for one head, and
        // another head a run of its own.
        let unentitled = Waiting::Unentitled { named: 3, held: 2 };
        let suspended = Waiting::Suspended { named: 3, held: 2 };
        set.push(at(1006, unentitled));
        set.push(at(1007, unentitled));
        set.push(at(1008, Waiting::Unentitled { named: 4, held: 2 }));
        set.push(at(1009, suspended));
        set.push(at(1010, suspended));
        set.push(at(1011, Waiting::Suspended { named: 4, held: 2 }));
        let said = super::aside(&set);
        let lines: Vec<&str> = said.lines().collect();
        assert!(
            lines[0].starts_with("1010 entries set aside, no verdict on them yet"),
            "{said}"
        );
        assert!(
            lines[1].starts_with("  entries 1 to 1000: not judged: who signed it is unknown here"),
            "{said}"
        );
        assert!(
            lines[2].starts_with("  entry 1001: not judged yet: it depends on entry 1"),
            "{said}"
        );
        assert!(lines[3].starts_with("  entry 1003: "), "{said}");
        assert!(lines[4].contains("names the register at 3 acts"), "{said}");
        assert!(lines[5].contains("names the register at 4 acts"), "{said}");
        assert_eq!(
            lines[6],
            "  entries 1006 to 1007: not judged yet: its signer is known, but without the right \
             at the head held here, 2 acts -- it names the register at 3 acts, and is judged \
             there once the register here holds that head"
        );
        assert!(
            lines[7].starts_with("  entry 1008: ") && lines[7].contains("register at 4 acts"),
            "{said}"
        );
        assert_eq!(
            lines[8],
            "  entries 1009 to 1010: not judged yet: its signer is known, but suspended at the \
             head held here, 2 acts -- it names the register at 3 acts, and is judged there once \
             the register here holds that head"
        );
        assert!(
            lines[9].starts_with("  entry 1011: ") && lines[9].contains("register at 4 acts"),
            "{said}"
        );
        assert_eq!(lines.len(), 10, "{said}");
        assert!(
            super::aside(&[at(7, unknown)]).starts_with("1 entry set aside, no verdict on it yet"),
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn journal_verify_exits_0_where_the_ledger_holds_3_where_it_lags_and_4_where_it_does_not() {
        // Technique: decision table over the ledger's three verdicts, asked
        // as the command line asks; oracle: decision 0075 and CLI-050 -- 0
        // where everything verified holds, 3 where a part has no verdict, 4
        // where a signature or seal does not verify, a ledger put back, an
        // entry's bytes or the checkpoint changed -- and decision 0379 item
        // 8: a register that lags is no verdict.
        let run = |config: &Path, anna: &PrivateKey| {
            journal::command(
                &Journals::Verify(JournalVerifyArguments {
                    config: Some(config.to_owned()),
                }),
                &asking(anna),
                &Output::new(false),
            )
            .expect("a verdict")
        };
        let holding = tempfile::tempdir().expect("a directory");
        let (file, anna) = project(holding.path(), true);
        assert_eq!(run(holding.path(), &anna), ExitCode::SUCCESS);
        assert_eq!(run(&file, &anna), ExitCode::SUCCESS);
        let longer = fs::read_to_string(replica_of(&file).join("ledger/checkpoint"))
            .expect("the longer ledger's head");
        let lagging = tempfile::tempdir().expect("a directory");
        let (lagging_file, lagging_anna) = project(lagging.path(), true);
        put_back(&lagging_file, lagging.path());
        assert_eq!(
            run(lagging.path(), &lagging_anna),
            ExitCode::from(INCOMPLETE)
        );
        // A ledger put back under the checkpoint held since: the longer
        // ledger's head, by the same key, kept in the vault beside an
        // empty replica.
        let put_back = tempfile::tempdir().expect("a directory");
        let (back, back_anna) = project(put_back.path(), false);
        hold(&back, &back_anna, &longer);
        assert_eq!(
            verdict(&back, &asking(&back_anna), &Output::new(false)).expect("a verdict"),
            Verdict::Fails
        );
        assert_eq!(
            run(put_back.path(), &back_anna),
            ExitCode::from(DOES_NOT_HOLD)
        );
        // An entry's bytes changed in the store: its bundle no longer hashes
        // to the tree the checkpoint signs.
        let bundle = replica_of(&file).join("ledger/tile/entries/000.p/3");
        let mut bytes = fs::read(&bundle).expect("the entries' bundle");
        *bytes.last_mut().expect("a byte") ^= 1;
        fs::set_permissions(&bundle, fs::Permissions::from_mode(0o600)).expect("writable");
        fs::write(&bundle, bytes).expect("changed");
        assert_eq!(run(holding.path(), &anna), ExitCode::from(DOES_NOT_HOLD));
        // And the highest checkpoint held, changed, is no checkpoint of it.
        hold(&back, &back_anna, "no checkpoint\n");
        assert_eq!(
            run(put_back.path(), &back_anna),
            ExitCode::from(DOES_NOT_HOLD)
        );
    }

    #[test]
    fn journal_verify_refuses_an_entry_dated_past_tomorrow_rather_than_waiting_for_it() {
        // Technique: error guessing (a known signer's entry dated the day
        // after tomorrow, appended by the log's engine past the writer, as
        // a computer whose clock ran ahead appends it; read against the
        // register here, and against the register put back, where it names
        // a head beyond); oracle: D-20261231-0250 and D-20261231-1241 -- an
        // entry dated more than a day after today here is refused for its
        // day whoever signed it and whatever head it names: a verdict (4),
        // never an entry that waits (3).
        let directory = tempfile::tempdir().expect("a directory");
        let (file, anna) = project(directory.path(), true);
        let state = opened(&file, &anna, held(&file))
            .expect("it opens")
            .state()
            .clone();
        let entry = Entry {
            day: atomos_vault::administrator::Day::today().days_later(2),
            after: state.seen(),
            register: state.register_head(),
            body: Body::Fields {
                kind: Kind::IncidentOpen,
                fields: vec![Field::new("subject", "ahead").expect("a field")],
            },
        };
        let signed = Signed::made(entry.statement().expect("a statement"), &anna).expect("signed");
        let mut log = atomos_ledger::log::Log::reopen(
            atomos_ledger::store::Directory::open(&replica_of(&file).join("ledger"))
                .expect("its store"),
            signer(),
            "atomos-project/office",
        )
        .expect("its log");
        log.append(&[signed.bytes().as_slice()], None)
            .expect("the engine takes any bytes");
        hold(&file, &anna, log.reader().note());
        drop(log);
        let run = || {
            journal::command(
                &Journals::Verify(JournalVerifyArguments {
                    config: Some(directory.path().to_owned()),
                }),
                &asking(&anna),
                &Output::new(false),
            )
            .expect("a verdict")
        };
        assert_eq!(run(), ExitCode::from(DOES_NOT_HOLD));
        put_back(&file, directory.path());
        assert_eq!(run(), ExitCode::from(DOES_NOT_HOLD));
    }

    #[test]
    fn journal_verify_refuses_a_removed_signer_s_entry_naming_a_head_beyond_rather_than_waiting() {
        // Technique: error guessing (Anna's key removed, by her own act,
        // logged after the ledger's entries were made, then an entry of hers
        // naming a register head beyond the register here, appended by the
        // log's engine past the writer); oracle: D-20261231-0250 -- a
        // removal is final, so the entry is refused at once: a verdict (4),
        // never an entry set aside as signed by a key unknown here (3).
        let directory = tempfile::tempdir().expect("a directory");
        let (file, anna) = project(directory.path(), true);
        let root = crate::register::directory(&file);
        let checkpoints =
            Composite::new(&origin("office"), &Key::new(Box::new(REGISTER_SEED))).expect("a key");
        let mut kept = Kept::reopen(&root, checkpoints, "office").expect("the register");
        let act = Act {
            project: "office".to_owned(),
            kind: Acting::Removal,
            id: ActId::new().expect("an id"),
            subject: Subject::Administrator,
            about: kept.register().key_id(&anna.public().expect("a key")),
            body: Acted::Bare,
        };
        // A week after the entries' day: no act an entry's day cannot have
        // missed, so the entries before still hold.
        let logged = LOGGED + 7 * 86_400_000;
        kept.offer(
            act.signed(&anna).expect("signed"),
            logged,
            &Limits::default(),
        )
        .expect("her own removal");
        drop(kept);
        let state = opened(&file, &anna, held(&file))
            .expect("it opens")
            .state()
            .clone();
        let entry = Entry {
            day: "2026-12-24".parse().expect("a day"),
            after: state.seen(),
            register: atomos_project_ledger::entry::Seen {
                size: state.register_head().size + 1,
                root: state.register_head().root,
            },
            body: Body::Fields {
                kind: Kind::IncidentOpen,
                fields: vec![Field::new("subject", "removed").expect("a field")],
            },
        };
        let signed = Signed::made(entry.statement().expect("a statement"), &anna).expect("signed");
        let mut log = atomos_ledger::log::Log::reopen(
            atomos_ledger::store::Directory::open(&replica_of(&file).join("ledger"))
                .expect("its store"),
            signer(),
            "atomos-project/office",
        )
        .expect("its log");
        log.append(&[signed.bytes().as_slice()], None)
            .expect("the engine takes any bytes");
        hold(&file, &anna, log.reader().note());
        drop(log);
        let (output, kept) = Output::kept(false);
        assert_eq!(
            verdict(&file, &asking(&anna), &output).expect("a verdict"),
            Verdict::Fails
        );
        assert!(
            kept.status().contains(&format!(
                "entry 3 does not hold: it is signed by {}, a key the register at 4 acts had \
                 removed",
                anna.public().expect("a key").fingerprint()
            )),
            "{}",
            kept.status()
        );
        assert_eq!(
            journal::command(
                &Journals::Verify(JournalVerifyArguments {
                    config: Some(directory.path().to_owned()),
                }),
                &asking(&anna),
                &Output::new(false),
            )
            .expect("a verdict"),
            ExitCode::from(DOES_NOT_HOLD)
        );
    }
}
