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
//! where it is lost ([`crate::register::Lost`]); neither writes. A
//! ledger put back under the checkpoint the replica verified last, a fork
//! of it, or an entry that does not hold is said as the refusal it is, and
//! nothing of it is listed.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_ledger::log;
use atomos_output::Output;
use atomos_project_ledger::replica::{self, Behind, ENDING, Replica};
use atomos_project_ledger::verify::Accepted;
use atomos_register::kept::Read;

use crate::command_line::arguments::Ledgers;
use crate::journal::Verdict;
use crate::reading;

/// `atomos ledger <verb>`.
///
/// # Errors
///
/// As [`opened`], and a project's file or register that does not read.
pub(crate) fn command(what: &Ledgers) -> Result<(), Error> {
    let Ledgers::List { project } = what;
    let project = reading::found(project.as_deref())?;
    let replica = opened(&project, || crate::register::held(&project))?;
    atomos_output::answer(&listed(&replica_of(&project), &replica));
    Ok(())
}

/// The project ledger's part of `atomos journal verify`, of the project
/// whose file is `project`: the whole ledger verified and what it holds
/// said ([`Verdict::Holds`]); a ledger that does not hold -- an entry
/// refused, a ledger put back or forked -- said as the refusal it is
/// ([`Verdict::Fails`], the exit of a signature that does not verify); and
/// no verdict where the project keeps none yet, or where the register held
/// here lags behind the ledger (decision 0379 item 8: staleness is said,
/// never a verdict).
///
/// # Errors
///
/// A replica or a register that cannot be read.
pub(crate) fn verdict(project: &Path, output: &Output) -> Result<Verdict, Error> {
    let root = replica_of(project);
    if !root.is_dir() {
        output.note(&format!(
            "{} keeps no project ledger yet, so nothing of it can be verified",
            project.display()
        ));
        return Ok(Verdict::Unverifiable);
    }
    match Replica::open(&root, crate::register::held(project)?) {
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

/// Whether `error` says that the replica's bytes were read and do not
/// verify -- an entry refused, the ledger put back or forked, a checkpoint
/// or a tile that is not what was signed -- rather than that they could not
/// be read: a verdict, not a fault.
fn does_not_hold(error: &replica::Error) -> bool {
    matches!(
        error,
        replica::Error::Refused(_)
            | replica::Error::Rollback { .. }
            | replica::Error::Fork { .. }
            | replica::Error::Verified { .. }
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

/// What is said where the register held here lags behind the ledger.
fn lagging(behind: Behind) -> String {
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
/// verified whole against the register `register` reads.
///
/// # Errors
///
/// A project that keeps no ledger, the register's, and every refusal of
/// the replica's.
fn opened(
    project: &Path,
    register: impl FnOnce() -> Result<Read, Error>,
) -> Result<Replica, Error> {
    let root = replica_of(project);
    anyhow::ensure!(
        root.is_dir(),
        "{} keeps no ledger: {} is not there. The project's publications and its vault's \
         writes are entries of it once publishing for teams and the project's store write \
         them (roadmap M9.16, M9.43)",
        project.display(),
        root.display()
    );
    Replica::open(&root, register()?).with_context(|| format!("{} does not verify", root.display()))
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
    use atomos_secret::Key;
    use atomos_statement::{Digest, Field, Signed};
    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::administrator::rights::Grants;

    use super::{command, listed, opened, replica_of, verdict, verified};
    use crate::command_line::arguments::{JournalVerifyArguments, Journals, Ledgers};
    use crate::journal::{self, DOES_NOT_HOLD, Verdict};
    use crate::scan::INCOMPLETE;

    /// The tests' project file, with the machines it names.
    const PROJECT: &str = "name: office\nsites:\n  - name: berlin\n    timezone: \
                           Europe/Berlin\nmachines:\n  - name: gw\n    instances: one\n";

    /// The noon of 2026-12-20, when the register's acts are logged.
    const LOGGED: u64 = 1_797_768_000_000;

    /// A project in `directory`: its file, Anna's register beside it --
    /// her key granted `full`, the recovery key named -- and, where
    /// `whole`, Ben granted `full` too and a replica with a version
    /// proposed by Anna, published by Ben, and an incident Anna closed,
    /// each by its actor alone.
    fn project(directory: &Path, whole: bool) -> PathBuf {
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
        let signer = Composite::new("atomos-project/office", &Key::new(Box::new([1; 32])))
            .expect("a composite key");
        let mut writer = Writer::create(&replica_of(&file), "atomos-project/office", signer, read)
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
        file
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

    #[test]
    fn the_list_says_every_entry_in_order_with_the_register_and_who_signed_it() {
        // Technique: example; oracle: research `project-store.md` §6.14 --
        // `ledger list`, "the acts" -- each by its position, day, kind,
        // digest, the register's head it was judged against, and its actor.
        let directory = tempfile::tempdir().expect("a directory");
        let file = project(directory.path(), true);
        let replica = opened(&file, || held(&file)).expect("it opens");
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
        let file = project(directory.path(), true);
        let replica = opened(&file, || held(&file)).expect("it opens");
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
        let file = project(alone.path(), false);
        let text = verified(
            &replica_of(&file),
            &opened(&file, || held(&file)).expect("it opens"),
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
        // project that keeps none has none.
        let directory = tempfile::tempdir().expect("a directory");
        let file = project(directory.path(), true);
        let before = fs::read(replica_of(&file).join("ledger.verified")).expect("kept");
        command(&Ledgers::List {
            project: Some(directory.path().to_owned()),
        })
        .expect("it says");
        let output = Output::new(false);
        assert_eq!(verdict(&file, &output).expect("it holds"), Verdict::Holds);
        assert_eq!(
            fs::read(replica_of(&file).join("ledger.verified")).expect("kept"),
            before
        );
        let none = tempfile::tempdir().expect("a directory");
        let file = none.path().join(atomos_config::project::FILE);
        fs::write(&file, PROJECT).expect("a project's file");
        assert_eq!(
            verdict(&file, &output).expect("no ledger"),
            Verdict::Unverifiable
        );
    }

    #[test]
    fn a_register_without_the_heads_the_ledger_names_leaves_it_without_a_verdict() {
        // Technique: equivalence classes (a register that lacks the heads
        // the entries name, none kept, no replica, a replica without its
        // trust); oracle: decision 0379 item 8 -- a register that lags is
        // said, never a verdict -- and decision 0349 as amended: every
        // entry is judged where the register holds the head it names, the
        // replica beside the project's file, its absence said.
        let directory = tempfile::tempdir().expect("a directory");
        let file = project(directory.path(), true);
        let replica = opened(&file, || Ok(Read::empty("office"))).expect("it opens");
        assert_eq!(
            replica.behind(),
            Some(Behind {
                position: 0,
                named: 3,
                held: 0
            })
        );
        let listed = listed(&replica_of(&file), &replica);
        assert!(
            listed.ends_with(
                "And entry 0 names the register at 3 acts, and the register here holds 0 acts: \
                 it and the entries after it are judged once the register here holds that head \
                 -- no verdict on them yet (decision 0379 item 8).\n"
            ),
            "{listed}"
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
            verdict(&file, &Output::new(false)).expect("no verdict"),
            Verdict::Unverifiable
        );
        let empty = tempfile::tempdir().expect("a directory");
        let file = empty.path().join(atomos_config::project::FILE);
        fs::write(&file, "").expect("a project's file");
        let said = atomos_error::said(
            opened(&file, || held(&file))
                .expect_err("no ledger")
                .as_ref(),
        );
        assert!(said.contains("keeps no ledger"), "{said}");
        fs::create_dir(replica_of(&file)).expect("an empty directory");
        let said = atomos_error::said(
            opened(&file, || Ok(Read::empty("office")))
                .expect_err("no trust")
                .as_ref(),
        );
        assert!(said.contains("does not verify"), "{said}");
        fs::write(&file, PROJECT).expect("a project's file");
        let said = atomos_error::said(
            verdict(&file, &Output::new(false))
                .expect_err("no trust")
                .as_ref(),
        );
        assert!(said.contains("could not be read"), "{said}");
    }

    #[test]
    fn journal_verify_exits_0_where_the_ledger_holds_3_where_it_lags_and_4_where_it_does_not() {
        // Technique: decision table over the ledger's three verdicts, asked
        // as the command line asks; oracle: decision 0075 and CLI-050 -- 0
        // where everything verified holds, 3 where a part has no verdict, 4
        // where a signature or seal does not verify, a ledger put back, an
        // entry's bytes or the checkpoint changed -- and decision 0379 item
        // 8: a register that lags is no verdict.
        let run = |config: &Path| {
            journal::command(
                &Journals::Verify(JournalVerifyArguments {
                    config: Some(config.to_owned()),
                }),
                &Output::new(false),
            )
            .expect("a verdict")
        };
        let holding = tempfile::tempdir().expect("a directory");
        let file = project(holding.path(), true);
        assert_eq!(run(holding.path()), ExitCode::SUCCESS);
        assert_eq!(run(&file), ExitCode::SUCCESS);
        let lagging = tempfile::tempdir().expect("a directory");
        let file = project(lagging.path(), true);
        fs::remove_dir_all(crate::register::directory(&file)).expect("no register");
        assert_eq!(run(lagging.path()), ExitCode::from(INCOMPLETE));
        // A ledger put back under the checkpoint verified since: the
        // longer ledger's checkpoint kept beside an empty one.
        let put_back = tempfile::tempdir().expect("a directory");
        let file = project(put_back.path(), false);
        fs::copy(
            replica_of(&holding.path().join(atomos_config::project::FILE)).join("ledger.verified"),
            replica_of(&file).join("ledger.verified"),
        )
        .expect("copied");
        assert_eq!(
            verdict(&file, &Output::new(false)).expect("a verdict"),
            Verdict::Fails
        );
        assert_eq!(run(put_back.path()), ExitCode::from(DOES_NOT_HOLD));
        // An entry's bytes changed in the store: its bundle no longer hashes
        // to the tree the checkpoint signs.
        let bundle = replica_of(&holding.path().join(atomos_config::project::FILE))
            .join("ledger/tile/entries/000.p/3");
        let mut bytes = fs::read(&bundle).expect("the entries' bundle");
        *bytes.last_mut().expect("a byte") ^= 1;
        fs::set_permissions(&bundle, fs::Permissions::from_mode(0o600)).expect("writable");
        fs::write(&bundle, bytes).expect("changed");
        assert_eq!(run(holding.path()), ExitCode::from(DOES_NOT_HOLD));
        // And the checkpoint verified last, changed, is no checkpoint of it.
        let verified = replica_of(&file).join("ledger.verified");
        fs::set_permissions(&verified, fs::Permissions::from_mode(0o600)).expect("writable");
        fs::write(&verified, "no checkpoint\n").expect("changed");
        assert_eq!(run(put_back.path()), ExitCode::from(DOES_NOT_HOLD));
    }
}
