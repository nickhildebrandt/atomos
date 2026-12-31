// SPDX-License-Identifier: Apache-2.0

//! Whether a log whose checkpoint key's seed the project's vault keeps was
//! begun -- the admission register's ([`crate::register`]), the project
//! ledger's ([`crate::ledger`]) -- as the vault says it, by one reader for
//! both (D-20261225-0413-3; the coordinator's cut of 2026-12-29, brief
//! registerbegunsealed).
//!
//! **The opened vault tells, its seal checked; its names alone do not.** A
//! vault keeps its entries' names in the clear beside their sealed values,
//! and one seal over every line: a name taken out by hand reads, by the
//! names alone ([`super::names`]), as a log never begun, and breaks the
//! seal that opening the vault checks, which refuses it ([`opened`]). Where
//! the vault is opened -- by a command that signs, which asks the
//! passphrase of the administrator's key once, and by `atomos journal
//! verify` -- its entries decide: the seed kept, a log was begun; the seed
//! of one being begun alone, nothing was logged under it yet; neither, none
//! was. Where it is not opened -- a command that only reads never asks for
//! the key -- the seed's name in the clear still says a log was begun, as
//! taking a name out is what an attack does and putting one in protects
//! nothing; but a vault whose names keep no seed cannot be told from one
//! whose name was taken out, and is said so ([`Begun::Untold`]), never read
//! as a log never begun. The seed of one being begun is told by the opened
//! vault alone: by its name, a first write cut short cannot be told from a
//! seed's name taken out ([`Begun::Halfway`]).

use std::path::Path;

use anyhow::{Context as _, Error};
use atomos_vault::administrator::PrivateKey;
use atomos_vault::project;

/// How a command sees the project's vault as it asks whether a log was
/// begun.
#[derive(Clone, Copy)]
pub(crate) enum Sight<'a> {
    /// Opened with the administrator's key, its seal checked: what tells.
    Opened(&'a project::Vault),
    /// Not opened: the names its file keeps in the clear, read without the
    /// key, where it is there.
    Unopened,
}

impl<'a> Sight<'a> {
    /// The vault `opened` as [`opened`] opens it: none where no vault is,
    /// which [`begun`] tells by looking for it.
    pub(crate) fn of(opened: Option<&'a project::Vault>) -> Self {
        opened.map_or(Self::Unopened, Self::Opened)
    }
}

/// What the project's vault says of a log it keeps the seed of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Begun {
    /// No vault beside the project's file: nothing was begun with one here.
    NoVault,
    /// The opened vault keeps neither the seed nor the seed of one being
    /// begun: none was begun with it.
    Never,
    /// The opened vault keeps the seed of one being begun alone: a first
    /// write cut short before anything was logged.
    Beginning,
    /// The vault keeps the seed: a log was begun.
    Kept,
    /// The vault was not opened, and the names it keeps in the clear keep no
    /// seed: never begun, or the name taken out, which the opened vault
    /// alone tells apart.
    Untold,
    /// The vault was not opened, and the names it keeps in the clear keep
    /// the seed of one being begun alone: a first write cut short, which its
    /// writer finishes, or the seed's name taken out, which the opened vault
    /// alone tells apart.
    Halfway,
}

impl Begun {
    /// Whether whether a log was begun cannot be told without the vault's
    /// key: [`Begun::Untold`] or [`Begun::Halfway`].
    pub(crate) const fn untold(self) -> bool {
        matches!(self, Self::Untold | Self::Halfway)
    }
}

/// The entries of the project's vault that say whether a log was begun.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Seeds {
    /// The log, as a person names it: "an admission register".
    pub(crate) what: &'static str,
    /// The seed of its checkpoint key: where kept, it was begun.
    pub(crate) seed: &'static str,
    /// The seed of one being begun, where its writer begins in two steps.
    pub(crate) beginning: Option<&'static str>,
}

/// What the project's vault beside `project`, seen as `sight`, says of the
/// log whose entries are `seeds`.
///
/// # Errors
///
/// Unopened: a vault whose presence cannot be told, and one there that
/// does not read -- never taken for one that keeps no seed.
pub(crate) fn begun(project: &Path, sight: Sight<'_>, seeds: Seeds) -> Result<Begun, Error> {
    if let Sight::Opened(opened) = sight {
        return Ok(if opened.holds(seeds.seed) {
            Begun::Kept
        } else if seeds
            .beginning
            .is_some_and(|beginning| opened.holds(beginning))
        {
            Begun::Beginning
        } else {
            Begun::Never
        });
    }
    let path = super::beside(project);
    if !path
        .try_exists()
        .with_context(|| format!("looking for {}, the project's vault", path.display()))?
    {
        return Ok(Begun::NoVault);
    }
    let names = super::names(&path)?;
    let holds = |name: &str| names.iter().any(|held| held == name);
    Ok(if holds(seeds.seed) {
        Begun::Kept
    } else if seeds.beginning.is_some_and(holds) {
        Begun::Halfway
    } else {
        Begun::Untold
    })
}

/// What is said where [`begun`] answers [`Begun::Untold`] for the project
/// whose file is `project`: what cannot be told, and why. Who says it names
/// after it the command that tells.
pub(crate) fn untold(project: &Path, seeds: Seeds) -> String {
    format!(
        "whether {} began {} cannot be told without the administrator's key: the names its vault \
         keeps in the clear keep no {} -- none ever begun, or the name taken out of the vault, \
         which only the vault opened, its seal checked, tells apart",
        project.display(),
        seeds.what,
        seeds.seed
    )
}

/// The project's vault beside `project` opened with `key`, its seal checked
/// and held to the project's file as [`super::opened_with`] opens it, where
/// it is there: what a command that signs reads whether a log was begun
/// from. None where no vault is.
///
/// # Errors
///
/// A vault whose presence cannot be told, and as [`super::opened_with`]: a
/// vault whose seal does not hold said as the refusal of what was to be
/// read from it.
pub(crate) fn opened(project: &Path, key: &PrivateKey) -> Result<Option<project::Vault>, Error> {
    let path = super::beside(project);
    if !path
        .try_exists()
        .with_context(|| format!("looking for {}, the project's vault", path.display()))?
    {
        return Ok(None);
    }
    super::opened_with(project, key).map(Some).map_err(unsealed)
}

/// The project's vault as `guard` holds it, opened with `key` as
/// [`opened`] opens it: none where the guard found no vault when its lock
/// was taken.
///
/// # Errors
///
/// As [`super::Guard::opened_with`], a vault whose seal does not hold said
/// as the refusal of what was to be read from it.
pub(crate) fn guarded(
    guard: &super::Guard,
    key: &PrivateKey,
) -> Result<Option<project::Vault>, Error> {
    if guard.read.is_none() {
        return Ok(None);
    }
    guard.opened_with(key).map(Some).map_err(unsealed)
}

/// `error`, of opening the project's vault, said as what it refuses where
/// the vault's seal does not hold: whether the admission register or the
/// project ledger was begun is never read from it.
pub(crate) fn unsealed(error: Error) -> Error {
    let broken = error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<atomos_vault::Error>(),
            Some(atomos_vault::Error::Unsealed)
        )
    });
    if !broken {
        return error;
    }
    error.context(
        "the project's vault is refused, and nothing of the admission register or the project \
         ledger is read from it: whether either was begun is the opened vault's to say, and an \
         entry's name taken out of its file by hand -- the seed of a register or a ledger among \
         them -- breaks its seal, as any line changed does",
    )
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_secret::Buffer;
    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::project;

    use super::{Begun, Seeds, Sight, begun, guarded, opened, unsealed, untold};

    /// The entries of a log of the tests', begun in two steps.
    const TWO: Seeds = Seeds {
        what: "an admission register",
        seed: "register_checkpoint",
        beginning: Some("register_checkpoint_begun"),
    };

    /// The entries of a log of the tests', begun in one.
    const ONE: Seeds = Seeds {
        what: "a project ledger",
        seed: "ledger_checkpoint",
        beginning: None,
    };

    /// A project's file in `at`, of one machine.
    fn project(at: &Path) -> PathBuf {
        let file = at.join("atomos.project.yaml");
        std::fs::write(
            &file,
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  - \
             name: gw\n    instances: one\n",
        )
        .expect("a project");
        std::fs::write(at.join("gw.atomos.yaml"), "# gw\n").expect("a machine");
        atomos_config::recommended::write(at).expect("its choices written");
        file
    }

    /// The vault of the project whose file is `file`, encrypted to `key`
    /// and keeping `entries`, laid down through its one writer, the guard.
    fn vaulted(file: &Path, key: &PrivateKey, entries: &[&str]) {
        let path = crate::vault::beside(file);
        if path.exists() {
            std::fs::remove_file(&path).expect("taken away");
        }
        crate::vault::written::forgotten(&path);
        let mut made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
        made.anchored(&crate::vault::anchor_now(file).expect("an anchor"))
            .expect("anchored");
        for entry in entries {
            made.put_generated(entry, &Buffer::from(&[7; 32][..]))
                .expect("put");
        }
        let mut guard = crate::vault::Guard::taken(file).expect("taken");
        guard.write_anew(&made).expect("written");
    }

    /// The vault's file with every line naming `entry` taken out by hand.
    fn edited_out(file: &Path, entry: &str) {
        let path = crate::vault::beside(file);
        let text = std::fs::read_to_string(&path).expect("the vault");
        let kept: String = text
            .lines()
            .filter(|line| !line.starts_with(&format!("{entry}\t")))
            .flat_map(|line| [line, "\n"])
            .collect();
        assert_ne!(kept, text);
        std::fs::write(&path, kept).expect("edited");
    }

    /// Verifies: D-20261225-0413-3. Technique: decision-table. Oracle:
    /// specification (the coordinator's cut of 2026-12-29, brief
    /// registerbegunsealed item 1).
    ///
    /// Every row of what the vault holds -- none; the seed; the seed of one
    /// being begun; both; neither; the seed's name taken out by hand --
    /// read opened and not: opened, the entries decide and a name taken out
    /// is refused as the seal it breaks; not opened, the seed's name says
    /// begun, and every vault whose names keep none is untold -- halfway
    /// where they keep the seed of one being begun; no vault is none either
    /// way. A log begun in one step has no seed of one being begun.
    #[test]
    fn the_opened_vault_tells_whether_a_log_was_begun_and_its_names_alone_only_that_it_was() {
        let at = tempfile::tempdir().expect("a directory");
        let file = project(at.path());
        let key = PrivateKey::generate().expect("a key");
        let read = |seeds| {
            let opened = opened(&file, &key).expect("opened");
            let seen = begun(&file, Sight::of(opened.as_ref()), seeds).expect("told");
            let unopened = begun(&file, Sight::Unopened, seeds).expect("told");
            (seen, unopened)
        };
        assert_eq!(read(TWO), (Begun::NoVault, Begun::NoVault));
        for (entries, two, one) in [
            (
                &["register_checkpoint"][..],
                (Begun::Kept, Begun::Kept),
                (Begun::Never, Begun::Untold),
            ),
            (
                &["register_checkpoint_begun"][..],
                (Begun::Beginning, Begun::Halfway),
                (Begun::Never, Begun::Untold),
            ),
            (
                &["register_checkpoint", "register_checkpoint_begun"][..],
                (Begun::Kept, Begun::Kept),
                (Begun::Never, Begun::Untold),
            ),
            (
                &["wlan-office", "ledger_checkpoint"][..],
                (Begun::Never, Begun::Untold),
                (Begun::Kept, Begun::Kept),
            ),
            (
                &[][..],
                (Begun::Never, Begun::Untold),
                (Begun::Never, Begun::Untold),
            ),
        ] {
            vaulted(&file, &key, entries);
            assert_eq!(read(TWO), two, "{entries:?}");
            assert_eq!(read(ONE), one, "{entries:?}");
        }
        assert!(Begun::Untold.untold() && Begun::Halfway.untold());
        for told in [Begun::NoVault, Begun::Never, Begun::Beginning, Begun::Kept] {
            assert!(!told.untold(), "{told:?}");
        }
        // The seed's name taken out by hand: untold by the names, refused
        // where the vault is opened, saying what it refuses and why.
        vaulted(&file, &key, &["register_checkpoint", "ledger_checkpoint"]);
        edited_out(&file, "register_checkpoint");
        assert_eq!(
            begun(&file, Sight::Unopened, TWO).expect("told"),
            Begun::Untold
        );
        assert_eq!(
            begun(&file, Sight::Unopened, ONE).expect("told"),
            Begun::Kept
        );
        let refused = opened(&file, &key).expect_err("its seal broken");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.starts_with(
                "the project's vault is refused, and nothing of the admission register or the \
                 project ledger is read from it: whether either was begun is the opened vault's \
                 to say, and an entry's name taken out of its file by hand -- the seed of a \
                 register or a ledger among them -- breaks its seal, as any line changed does"
            ),
            "{said}"
        );
        assert!(
            said.contains("the vault does not match its own seal: a line in it was changed"),
            "{said}"
        );
    }

    /// Verifies: D-20261225-0413-3. Technique: partition. Oracle:
    /// specification.
    ///
    /// A vault that does not open for another reason than its seal -- not
    /// encrypted to the key -- is refused as it is, never said as a seal
    /// broken; and one whose presence cannot be told, or that is no vault,
    /// is refused unopened too, never read as one that keeps no seed.
    #[test]
    fn a_vault_that_does_not_open_or_cannot_be_read_is_refused_as_it_is() {
        let at = tempfile::tempdir().expect("a directory");
        let file = project(at.path());
        let (key, stranger) = (
            PrivateKey::generate().expect("a key"),
            PrivateKey::generate().expect("a key"),
        );
        vaulted(&file, &key, &[]);
        let refused = opened(&file, &stranger).expect_err("not the stranger's");
        let said = atomos_error::said(refused.as_ref());
        assert!(!said.contains("is refused, and nothing of"), "{said}");
        assert!(
            said.starts_with(&format!(
                "opening {}",
                crate::vault::beside(&file).display()
            )),
            "{said}"
        );
        let other = unsealed(anyhow::anyhow!("another fault"));
        assert_eq!(atomos_error::said(other.as_ref()), "another fault");

        std::fs::write(crate::vault::beside(&file), "no vault\n").expect("written");
        let refused = begun(&file, Sight::Unopened, TWO).expect_err("no vault");
        assert!(
            atomos_error::said(refused.as_ref()).starts_with("reading "),
            "{refused:?}"
        );
        let path = crate::vault::beside(&file);
        std::fs::remove_file(&path).expect("taken away");
        std::os::unix::fs::symlink(&path, &path).expect("a loop");
        for refused in [
            begun(&file, Sight::Unopened, TWO).expect_err("cannot be told"),
            opened(&file, &key).map(|_| ()).expect_err("cannot be told"),
        ] {
            assert!(
                atomos_error::said(refused.as_ref()).starts_with(&format!(
                    "looking for {}, the project's vault",
                    path.display()
                )),
                "{refused:?}"
            );
        }
    }

    /// Verifies: D-20261225-0413-3. Technique: partition. Oracle:
    /// specification (brief registerbegunsealed item 1).
    ///
    /// The vault a command holds the lock of, opened as [`opened`] opens
    /// it: none where no vault is, the vault where its seal holds, and one
    /// whose seed's name was taken out by hand refused as the seal it
    /// breaks, never read as one that keeps no seed.
    #[test]
    fn the_vault_a_command_holds_opens_as_the_one_it_reads() {
        let at = tempfile::tempdir().expect("a directory");
        let file = project(at.path());
        let key = PrivateKey::generate().expect("a key");
        let held = |file: &Path| {
            let guard = crate::vault::Guard::taken(file).expect("taken");
            guarded(&guard, &key)
        };
        assert!(held(&file).expect("no vault").is_none());
        vaulted(&file, &key, &[TWO.seed]);
        let opened = held(&file).expect("it opens").expect("a vault");
        assert!(opened.holds(TWO.seed));
        edited_out(&file, TWO.seed);
        let refused = held(&file).map(|_| ()).expect_err("its seal broken");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.starts_with(
                "the project's vault is refused, and nothing of the admission register or the \
                 project ledger is read from it"
            ),
            "{said}"
        );
    }

    /// Verifies: D-20261225-0413-3. Technique: example. Oracle:
    /// specification.
    ///
    /// What is said of a vault whose names keep no seed names the project,
    /// the log and its seed, and both things it may be.
    #[test]
    fn what_cannot_be_told_is_said_with_both_things_it_may_be() {
        let project = Path::new("/projects/office/atomos.project.yaml");
        assert_eq!(
            untold(project, TWO),
            "whether /projects/office/atomos.project.yaml began an admission register cannot be \
             told without the administrator's key: the names its vault keeps in the clear keep \
             no register_checkpoint -- none ever begun, or the name taken out of the vault, which \
             only the vault opened, its seal checked, tells apart"
        );
        assert!(untold(project, ONE).contains("began a project ledger cannot be told"));
        assert!(untold(project, ONE).contains("keep no ledger_checkpoint -- none ever begun"));
    }
}
