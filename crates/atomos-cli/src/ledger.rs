// SPDX-License-Identifier: Apache-2.0

//! The project ledger as the project's replica holds it (decision 0349 as
//! amended on 2026-12-27, research `project-store.md` §6.14): `atomos
//! ledger list`, every act in order, and the ledger's part of `atomos
//! journal verify` ([`verdict`]), the whole ledger verified and what it
//! says of the project now -- one verb of the one verdict, never a second.
//!
//! Both read the replica beside the project's file and verify every entry
//! where it stands, against the project's admission register (decision
//! 0379), which alone says who may sign -- the register beside the
//! project's file, or the empty one where it keeps none, and a refusal
//! where it is lost ([`crate::register::Lost`]); neither writes.
//!
//! **What the replica is held to is the project's vault's, never its own
//! directory's** (the coordinator's ruling of 2026-12-29 on decision
//! 0349): the vault keeps, beside the register's seeds, the seed of the
//! ledger's checkpoint key, [`SEED`], and the highest checkpoint of the
//! ledger its writer kept, [`HELD`] -- both among the entries the vault's
//! commands refuse to change ([`crate::register::ENTRIES`]). The ledger's
//! origin is the project's, `atomos-project/<name>`, and its one key the
//! one the seed makes under it. So a replica is read with the vault opened,
//! by the administrator's key; a replica whose head another key signed, or
//! that is of another log, is refused saying what differs, and one put back
//! under the highest checkpoint held, a fork of it, or an entry that does
//! not hold is said as the refusal it is, and nothing of it is listed.
//!
//! **That a ledger was begun is the vault's to say, as the register's is**
//! (D-20261225-0413-3): where the vault keeps [`SEED`] -- its entry's name,
//! which a vault keeps in the clear -- a replica not there is a ledger lost
//! ([`Lost`]), refused, never one the project does not keep; where it keeps
//! none and no replica is there, the project never began one, and is told
//! so plainly; a replica there that the vault keeps no seed for is trusted
//! by nothing, and refused. The ledger's writer (roadmap M9.16, M9.43)
//! keeps the seed and the empty ledger's checkpoint in the vault as it
//! begins the replica, in an order a run cut short finishes, as the
//! register's writer does with [`crate::register::BEGUN`], and the head
//! it signed after every append.
//!
//! What this does not hold against is the register's too, said, not
//! hidden: whoever can write the vault's file as well as the replica can
//! put back an older vault and an older replica together, which the
//! highest checkpoint held then does not tell apart, take both away, an
//! entry's name with them, or put in a vault of their own made for the
//! administrators' public keys, which anyone has.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_ledger::key::{Composite, Verifier};
use atomos_ledger::log;
use atomos_output::Output;
use atomos_project_ledger::replica::{self, Behind, ENDING, Replica, Trust};
use atomos_project_ledger::verify::Accepted;
use atomos_register::kept::Read;

use crate::command_line::arguments::Ledgers;
use crate::journal::Verdict;
use crate::reading;
use crate::vault::{self, Asking};

/// The entry of the project's vault that keeps the seed of the ledger's
/// checkpoint key, beside the register's ([`crate::register::SEED`]):
/// where the vault keeps it, a ledger was begun, and a replica not there
/// is a ledger lost ([`Lost`]), never one the project does not keep.
pub(crate) const SEED: &str = "ledger_checkpoint";

/// The entry of the project's vault that keeps the highest checkpoint of
/// the ledger its writer kept, as its signed note: a replica shorter than
/// it is put back, one whose tree at its size is another a fork.
pub(crate) const HELD: &str = "ledger_checkpoint_held";

/// A project ledger the project's vault proves was begun -- it keeps
/// [`SEED`] -- whose replica is not there: never read as none, never
/// begun again (the coordinator's ruling of 2026-12-29 on decision 0349,
/// as D-20261225-0413-3 rules the register's).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the project ledger of {project} is lost: {replica} is not there, and the project's vault \
     {vault} keeps {seed}, so a ledger was begun. Nothing of it is verified until it is put back: \
     put {replica} back whole from the newest copy the project keeps -- its version control, or \
     another copy of its directory; a copy older than the highest checkpoint the vault keeps is \
     refused as put back. No command begins a new ledger in its place",
    project = .project.display(),
    replica = .replica.display(),
    vault = .vault.display(),
    seed = SEED
)]
pub(crate) struct Lost {
    /// The project's file.
    pub(crate) project: PathBuf,
    /// The replica's directory.
    pub(crate) replica: PathBuf,
    /// The project's vault, which keeps [`SEED`].
    pub(crate) vault: PathBuf,
}

/// `atomos ledger <verb>`, the ledger's trust read from the project's
/// vault, opened as `asking` asks.
///
/// # Errors
///
/// As [`opened`], and a project's file or register that does not read.
pub(crate) fn command(what: &Ledgers, asking: &Asking) -> Result<(), Error> {
    let Ledgers::List { project } = what;
    let project = reading::found(project.as_deref())?;
    let replica = opened(&project, asking, || crate::register::held(&project))?;
    atomos_output::answer(&listed(&replica_of(&project), &replica));
    Ok(())
}

/// The project ledger's part of `atomos journal verify`, of the project
/// whose file is `project`, its trust read from the project's vault, opened
/// as `asking` asks: the whole ledger verified and what it holds said
/// ([`Verdict::Holds`]); a ledger that does not hold -- an entry refused, a
/// replica whose head is not the trusted log's, a ledger put back or
/// forked -- said as the refusal it is ([`Verdict::Fails`], the exit of a
/// signature that does not verify); and no verdict where the project never
/// began one, or where the register held here lags behind the ledger
/// (decision 0379 item 8: staleness is said, never a verdict).
///
/// # Errors
///
/// [`Lost`], a replica the vault keeps no seed for, and a replica, a vault
/// or a register that cannot be read.
pub(crate) fn verdict(project: &Path, asking: &Asking, output: &Output) -> Result<Verdict, Error> {
    let Some(root) = begun(project)? else {
        output.note(&format!(
            "{} keeps no project ledger yet, so nothing of it can be verified",
            project.display()
        ));
        return Ok(Verdict::Unverifiable);
    };
    let register = crate::register::held(project)?;
    let trust = trust(project, &register, asking)?;
    match Replica::open(&root, &trust, register) {
        Ok(replica) => {
            atomos_output::answer(&verified(&root, &replica));
            Ok(replica.behind().map_or(Verdict::Holds, |behind| {
                output.note(&lagging(behind));
                Verdict::Unverifiable
            }))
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

/// The replica of the project whose file is `project`, where a ledger was
/// begun, as the project's vault says it: none where the vault keeps no
/// [`SEED`] and no replica is there.
///
/// # Errors
///
/// [`Lost`] where the vault keeps the seed and no replica is there; a
/// replica there the vault keeps no seed for, which nothing trusts; and a
/// vault or a replica whose presence cannot be told.
fn begun(project: &Path) -> Result<Option<PathBuf>, Error> {
    let root = replica_of(project);
    let there = root.try_exists().with_context(|| {
        format!(
            "looking for {}, the project ledger's replica",
            root.display()
        )
    })?;
    if crate::register::vault_holds(project, SEED)? {
        if !there {
            return Err(Error::from(Lost {
                project: project.to_owned(),
                replica: root,
                vault: vault::beside(project),
            }));
        }
        return Ok(Some(root));
    }
    anyhow::ensure!(
        !there,
        "{} holds a project ledger the project's vault {} keeps no {SEED} for: it was begun with \
         another vault, or written by someone else, and nothing of it is trusted until the vault \
         that keeps its {SEED} is put back. The replica is held to the vault's trust alone, never \
         to its own directory's",
        root.display(),
        vault::beside(project).display()
    );
    Ok(None)
}

/// The trust the project's vault keeps of the ledger of the project whose
/// file is `project`, whose register `register` reads: the vault opened by
/// the administrator's key as `asking` asks, the ledger's checkpoint key
/// made from [`SEED`] under the project's origin, and the highest
/// checkpoint kept, [`HELD`].
///
/// # Errors
///
/// A vault that does not open, a seed that is none, and no highest
/// checkpoint kept beside it.
fn trust(project: &Path, register: &Read, asking: &Asking) -> Result<Trust, Error> {
    vault::asked_for_opening(project, asking)?;
    let key = vault::administrator_key(asking)?;
    let opened = vault::opened_with(project, &key)?;
    let path = vault::beside(project);
    let seed = crate::register::seed_of(&opened, SEED, &path)?;
    let origin = replica::origin(register.register.project());
    let verifier = Composite::new(&origin, &seed)
        .and_then(|signer| Verifier::of(&signer))
        .context("making the ledger's checkpoint key")?;
    anyhow::ensure!(
        opened.holds(HELD),
        "{} keeps {SEED} and no {HELD}: the highest checkpoint of the ledger its writer kept is \
         gone, and no replica is taken without it, as one put back would pass",
        path.display()
    );
    let held = opened.get(HELD)?;
    let held = std::str::from_utf8(held.expose_secret())
        .with_context(|| format!("{HELD} in {} is no checkpoint's text", path.display()))?
        .to_owned();
    Ok(Trust {
        origin,
        keys: vec![verifier],
        held,
    })
}

/// Whether `error` says that the replica's bytes were read and do not
/// verify -- an entry refused, a head not the trusted log's, the ledger put
/// back or forked, a checkpoint or a tile that is not what was signed --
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
                    | log::Error::Tile { .. }
                    | log::Error::Bundle { .. }
                    | log::Error::Width { .. }
                    | log::Error::Mismatch { .. }
            )
    )
}

/// What is said where the register held here lags behind the ledger, or
/// holds no head an entry of a signer it does not know names.
fn lagging(behind: Behind) -> String {
    if !behind.known {
        return format!(
            "entry {} is not judged: the register held here ends at {}, the entry names {}, and \
             its signer is none the register here knows and allows -- it counts for nothing, and \
             it and the entries after it wait: fetch the register's newest head, at which a \
             signer still unknown is refused (decision 0349, the coordinator's ruling of \
             2026-12-29)",
            behind.position,
            acts(behind.held),
            acts(behind.named)
        );
    }
    format!(
        "entry {} names the register at {}, and the register here holds {}: it and the entries \
         after it are judged once the register here holds that head -- no verdict on them yet \
         (decision 0379 item 8)",
        behind.position,
        acts(behind.named),
        acts(behind.held)
    )
}

/// The replica of the project whose file is `project`: beside it, its
/// ending [`ENDING`].
pub(crate) fn replica_of(project: &Path) -> PathBuf {
    crate::program::beside(project, ENDING)
}

/// The replica of the project whose file is `project`, opened and
/// verified whole against the register `register` reads, held to the
/// trust the project's vault keeps of it, opened as `asking` asks.
///
/// # Errors
///
/// A project that never began a ledger, [`Lost`], the register's, the
/// vault's, and every refusal of the replica's.
fn opened(
    project: &Path,
    asking: &Asking,
    register: impl FnOnce() -> Result<Read, Error>,
) -> Result<Replica, Error> {
    let Some(root) = begun(project)? else {
        anyhow::bail!(
            "{} keeps no ledger: {} is not there, and the project's vault keeps no {SEED}. The \
             project's publications and its vault's writes are entries of it once publishing for \
             teams and the project's store write them (roadmap M9.16, M9.43)",
            project.display(),
            replica_of(project).display()
        );
    };
    let register = register()?;
    let trust = trust(project, &register, asking)?;
    Replica::open(&root, &trust, register)
        .with_context(|| format!("{} does not verify", root.display()))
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
/// order, and where the register held here lags behind the ledger.
fn listed(root: &Path, replica: &Replica) -> String {
    let mut text = format!(
        "The project ledger in {}: {}, each verified where it stands (decision 0349).\n",
        root.display(),
        entries(replica.entries().len() as u64)
    );
    for accepted in replica.entries() {
        text.push_str(&entry(accepted));
    }
    if let Some(behind) = replica.behind() {
        let _ = writeln!(text, "And {}.", lagging(behind));
    }
    text
}

/// The ledger's part of `atomos journal verify`: the checkpoint verified,
/// the register it was judged against, then what the ledger says of the
/// project at the last entry judged.
fn verified(root: &Path, replica: &Replica) -> String {
    let checkpoint = replica.checkpoint();
    let state = replica.state();
    let register = &state.register().checkpoint;
    let judged = state.position();
    let (verdict, verified) = if judged == checkpoint.size {
        ("holds", "each verified where it stands".to_owned())
    } else {
        (
            "is verified in part",
            format!(
                "the first {} of them verified where they stand",
                entries(judged)
            ),
        )
    };
    let mut text = format!(
        "The project ledger in {} {verdict}: {}, {verified}, the tree's root {} the \
         checkpoint's, and the checkpoint the one verified last or an extension of it (decision \
         0349).\n",
        root.display(),
        entries(checkpoint.size),
        hex::encode(checkpoint.root)
    );
    let last = if judged == 0 {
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
        hex::encode(register.root)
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
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use atomos_brake::limits::Limits;
    use atomos_ledger::key::{Composite, Verifier};
    use atomos_output::Output;
    use atomos_project_ledger::entry::{Body, Entry};
    use atomos_project_ledger::kind::Kind;
    use atomos_project_ledger::replica::{Behind, Writer};
    use atomos_register::act::{Act, ActId, Body as Acted, Kind as Acting, Person};
    use atomos_register::checkpoint::origin;
    use atomos_register::identity::Subject;
    use atomos_register::kept::{Kept, Read};
    use atomos_secret::{Buffer, Key};
    use atomos_statement::{Digest, Field, Signed};
    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::administrator::rights::Grants;

    use super::{HELD, Lost, SEED, command, listed, opened, replica_of, verdict, verified};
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

    /// A project in `directory` and the key of Anna, who administers it:
    /// its file, Anna's register beside it -- her key granted `full`, the
    /// recovery key named -- a replica begun with the seed of its key and
    /// its empty checkpoint kept in the project's vault, which is Anna's,
    /// and, where `whole`, Ben granted `full` too and a version proposed by
    /// Anna, published by Ben, and an incident Anna closed, each by its
    /// actor alone, the replica's head kept in the vault after them.
    fn project(directory: &Path, whole: bool) -> (PathBuf, PrivateKey) {
        let file = directory.join(atomos_config::project::FILE);
        fs::write(&file, PROJECT).expect("a project's file");
        fs::write(directory.join("gw.atomos.yaml"), "# gw\n").expect("a machine");
        atomos_config::recommended::write(directory).expect("its choices written");
        let root = crate::register::directory(&file);
        let checkpoints =
            Composite::new(&origin("office"), &Key::new(Box::new([2; 32]))).expect("a key");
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
            expires: "2099-12-31".parse().expect("a day"),
            rights: Grants::full(),
        };
        log(Acting::Grant, &anna, granted(Person([1; 16]), &anna), &anna);
        log(
            Acting::Recovery,
            &recovery,
            Acted::Recovery(recovery.public().expect("a key")),
            &anna,
        );
        if whole {
            log(
                Acting::Grant,
                &ben,
                granted(Person([2; 16]), &ben),
                &recovery,
            );
        }
        let read = kept.read().clone();
        let mut writer =
            Writer::create(&replica_of(&file), "atomos-project/office", signer(), read)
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
        // keeping what the ledger's writer keeps in it.
        let mut made = atomos_vault::project::Vault::create(&[anna.public().expect("public")])
            .expect("a vault");
        made.anchored(&vault::anchor_now(&file).expect("an anchor"))
            .expect("anchored");
        made.put_generated(SEED, &Buffer::from(&LEDGER_SEED[..]))
            .expect("put");
        made.put_generated(HELD, &Buffer::from(writer.note().as_bytes()))
            .expect("put");
        let mut guard = vault::Guard::taken(&file).expect("taken");
        guard.write_anew(&made).expect("written");
        (file, anna)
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

    /// `note` kept as the highest checkpoint held in the vault of the
    /// project whose file is `file`, opened with `anna`'s key.
    fn hold(file: &Path, anna: &PrivateKey, note: &str) {
        let mut guard = vault::Guard::taken(file).expect("taken");
        let mut opened = guard.opened_with(anna).expect("opened");
        opened
            .put_generated(HELD, &Buffer::from(note.as_bytes()))
            .expect("put");
        guard.write(&opened).expect("written");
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
    fn held(file: &Path) -> Result<Read, anyhow::Error> {
        crate::register::held(file)
    }

    /// The vault's file with every line of an entry named `prefix` taken
    /// out by hand: its seal no longer holds.
    fn edited_out(file: &Path, prefix: &str) {
        let path = vault::beside(file);
        let text = fs::read_to_string(&path).expect("the vault");
        let kept: String = text
            .lines()
            .filter(|line| !line.starts_with(prefix))
            .map(|line| format!("{line}\n"))
            .collect();
        assert_ne!(kept, text);
        fs::write(&path, kept).expect("edited");
    }

    #[test]
    fn red2_names_edited_out_of_the_vault_and_the_replica_deleted_is_refused() {
        // Red-before breaker of F2 (old API).
        let directory = tempfile::tempdir().expect("a directory");
        let (file, anna) = project(directory.path(), true);
        edited_out(&file, "ledger_");
        fs::remove_dir_all(replica_of(&file)).expect("deleted");
        let said = verdict(&file, &asking(&anna), &Output::new(false));
        assert!(said.is_err(), "read as never begun: {said:?}");
    }

    #[test]
    fn red2_a_replica_without_its_head_is_lost_and_without_a_tile_does_not_hold() {
        // Red-before breaker of F4 (old API).
        let directory = tempfile::tempdir().expect("a directory");
        let (file, anna) = project(directory.path(), true);
        let head = replica_of(&file).join("ledger/checkpoint");
        let kept = fs::read(&head).expect("the head");
        fs::remove_file(&head).expect("gone");
        let refused = verdict(&file, &asking(&anna), &Output::new(false)).expect_err("lost");
        assert!(refused.downcast_ref::<Lost>().is_some(), "{refused:?}");
        fs::write(&head, kept).expect("put back");
        let tile = replica_of(&file).join("ledger/tile/entries/000.p/3");
        fs::remove_file(&tile).expect("gone");
        let said = verdict(&file, &asking(&anna), &Output::new(false));
        assert!(matches!(said, Ok(Verdict::Fails)), "{said:?}");
    }

    #[test]
    fn red2_the_list_asks_nothing_and_verify_without_a_key_does_not_wait() {
        // Red-before breakers of the passphrase rule (old API).
        let directory = tempfile::tempdir().expect("a directory");
        let (file, _anna) = project(directory.path(), true);
        let listed = command(
            &Ledgers::List {
                project: Some(directory.path().to_owned()),
            },
            &Asking::new(false),
        );
        assert!(listed.is_ok(), "the list asked: {listed:?}");
        let said = verdict(&file, &Asking::new(false), &Output::new(false));
        assert!(matches!(said, Ok(Verdict::Unverifiable)), "{said:?}");
    }

    #[test]
    fn the_list_says_every_entry_in_order_with_the_register_and_who_signed_it() {
        // Technique: example; oracle: research `project-store.md` §6.14 --
        // `ledger list`, "the acts" -- each by its position, day, kind,
        // digest, the register's head it was judged against, and its actor.
        let directory = tempfile::tempdir().expect("a directory");
        let (file, anna) = project(directory.path(), true);
        let replica = opened(&file, &asking(&anna), || held(&file)).expect("it opens");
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
        assert!(
            text.ends_with(&format!("  by the person {}\n", Person([1; 16]))),
            "{text}"
        );
        assert_eq!(lines.len(), 10, "{text}");
    }

    #[test]
    fn verify_says_the_checkpoint_the_register_and_the_version_published() {
        // Technique: example; oracle: research `project-store.md` §6.14 --
        // "verify the whole ledger", `atomos journal verify`'s part -- and
        // decision 0379, whose register says who may sign.
        let directory = tempfile::tempdir().expect("a directory");
        let (file, anna) = project(directory.path(), true);
        let replica = opened(&file, &asking(&anna), || held(&file)).expect("it opens");
        let text = verified(&replica_of(&file), &replica);
        assert!(
            text.contains("holds: 3 entries, each verified where it stands"),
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
        let alone = tempfile::tempdir().expect("a directory");
        let (file, anna) = project(alone.path(), false);
        let text = verified(
            &replica_of(&file),
            &opened(&file, &asking(&anna), || held(&file)).expect("it opens"),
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
        command(
            &Ledgers::List {
                project: Some(directory.path().to_owned()),
            },
            &asking(&anna),
        )
        .expect("it says");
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
        assert_eq!(lost.replica, replica_of(&file));
        assert_eq!(lost.vault, vault::beside(&file));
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
        let refused = opened(&file, &asking(&anna), || held(&file)).expect_err("lost");
        assert!(refused.downcast_ref::<Lost>().is_some(), "{refused:?}");
        let refused = command(
            &Ledgers::List {
                project: Some(directory.path().to_owned()),
            },
            &asking(&anna),
        )
        .expect_err("lost");
        assert!(refused.downcast_ref::<Lost>().is_some(), "{refused:?}");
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
                held(&file).expect("the register"),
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
        let refused = opened(&file, &asking(&anna), || held(&file)).expect_err("not ours");
        assert!(
            atomos_error::said(refused.as_ref()).contains("holds a head signed by"),
            "{refused:?}"
        );
    }

    #[test]
    fn a_replica_the_vault_keeps_no_seed_for_is_trusted_by_nothing() {
        // Technique: equivalence classes (no vault, a vault without the
        // seed, a vault whose seed is no seed, a seed without the highest
        // checkpoint); oracle: the coordinator's ruling of 2026-12-29 on
        // decision 0349 -- the vault's trust alone, never the directory's.
        let directory = tempfile::tempdir().expect("a directory");
        let (file, anna) = project(directory.path(), false);
        let path = vault::beside(&file);
        let kept = fs::read(&path).expect("the vault");
        fs::remove_file(&path).expect("taken away");
        let said = atomos_error::said(
            verdict(&file, &Asking::new(true), &Output::new(false))
                .expect_err("no seed")
                .as_ref(),
        );
        assert!(
            said.contains("keeps no ledger_checkpoint for: it was begun with another vault"),
            "{said}"
        );
        fs::write(&path, &kept).expect("put back");
        let mut guard = vault::Guard::taken(&file).expect("taken");
        let mut opened = guard.opened_with(&anna).expect("opened");
        opened
            .put_generated(SEED, &Buffer::from(&[1; 5][..]))
            .expect("put");
        guard.write(&opened).expect("written");
        drop(guard);
        let said = atomos_error::said(
            verdict(&file, &asking(&anna), &Output::new(false))
                .expect_err("no seed")
                .as_ref(),
        );
        assert!(said.contains("is no seed of 32 bytes"), "{said}");
        let mut guard = vault::Guard::taken(&file).expect("taken");
        let mut opened = guard.opened_with(&anna).expect("opened");
        opened
            .put_generated(SEED, &Buffer::from(&LEDGER_SEED[..]))
            .expect("put");
        opened.remove(HELD);
        guard.write(&opened).expect("written");
        drop(guard);
        let said = atomos_error::said(
            verdict(&file, &asking(&anna), &Output::new(false))
                .expect_err("no checkpoint held")
                .as_ref(),
        );
        assert!(
            said.contains("keeps ledger_checkpoint and no ledger_checkpoint_held"),
            "{said}"
        );
    }

    #[test]
    fn a_register_without_the_heads_the_ledger_names_leaves_it_without_a_verdict() {
        // Technique: equivalence classes (a register that lacks the heads
        // the entries name, none kept, no replica); oracle: decision 0379
        // item 8 -- a register that lags is said, never a verdict -- and
        // decision 0349 as amended: every entry is judged where the
        // register holds the head it names, the replica beside the
        // project's file, its absence said.
        let directory = tempfile::tempdir().expect("a directory");
        let (file, anna) = project(directory.path(), true);
        let replica =
            opened(&file, &asking(&anna), || Ok(Read::empty("office"))).expect("it opens");
        assert_eq!(
            replica.behind(),
            Some(Behind {
                position: 0,
                named: 3,
                held: 0,
                known: false,
            })
        );
        let listed = listed(&replica_of(&file), &replica);
        assert!(
            listed.ends_with(
                "And entry 0 is not judged: the register held here ends at 0 acts, the entry \
                 names 3 acts, and its signer is none the register here knows and allows -- it \
                 counts for nothing, and it and the entries after it wait: fetch the register's \
                 newest head, at which a signer still unknown is refused (decision 0349, the \
                 coordinator's ruling of 2026-12-29).\n"
            ),
            "{listed}"
        );
        assert_eq!(
            super::lagging(Behind {
                position: 1,
                named: 3,
                held: 2,
                known: true,
            }),
            "entry 1 names the register at 3 acts, and the register here holds 2 acts: it and \
             the entries after it are judged once the register here holds that head -- no \
             verdict on them yet (decision 0379 item 8)"
        );
        let text = verified(&replica_of(&file), &replica);
        assert!(
            text.contains(
                "is verified in part: 3 entries, the first 0 entries of them verified where \
                 they stand"
            ),
            "{text}"
        );
        fs::remove_dir_all(crate::register::directory(&file)).expect("no register");
        assert_eq!(held(&file).expect("the empty register").checkpoint.size, 0);
        assert_eq!(
            verdict(&file, &asking(&anna), &Output::new(false)).expect("no verdict"),
            Verdict::Unverifiable
        );
        let empty = tempfile::tempdir().expect("a directory");
        let file = empty.path().join(atomos_config::project::FILE);
        fs::write(&file, "").expect("a project's file");
        let said = atomos_error::said(
            opened(&file, &Asking::new(true), || held(&file))
                .expect_err("no ledger")
                .as_ref(),
        );
        assert!(said.contains("keeps no ledger"), "{said}");
    }

    #[test]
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
        fs::remove_dir_all(crate::register::directory(&lagging_file)).expect("no register");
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
}
