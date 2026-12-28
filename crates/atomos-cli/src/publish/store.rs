// SPDX-License-Identifier: Apache-2.0

//! The versions `atomos publish` keeps of a machine (decision 0098), and
//! the chain of them a machine is pushed along.
//!
//! A version is of a *generation*, atomos's release. A machine moves
//! between generations by that release's step rule in atomos's one table
//! of them ([`atomos_modules::generations::ATOMOS_RELEASE`], roadmap
//! M16.1): one release at a time, so a version of one generation is taken
//! only by a machine that runs the generation before it or this one. The
//! first version published of each generation is its *barrier*, kept for
//! as long as the store is: a machine further behind is pushed each
//! barrier in turn, each signed again as it is pushed, before the version
//! asked for.
//!
//! A version's generation is atomos's release as the generation vector of
//! its build holds it, read from its build's record by the one reader of
//! that vector ([`atomos_engine::manifest::generations`], roadmap M16.2):
//! today the Debian release its root was laid from, carried by
//! `base-files` ([`atomos_modules::updates::RELEASE_CARRIER`]). When atomos
//! leaves Debian, the record names atomos's own release and only that
//! carrier changes; the rule and the chain stay as they are.
//!
//! Each version is kept in a directory of its name as the finished build
//! it is, under the version's name as `atomos build` names its files: the
//! three a machine asks for, the boot loader beside them and the build's
//! record -- so that whatever takes a finished build takes a kept version as
//! it is, `atomos test` starting it among them (roadmap M16.3, block
//! fieldversions). Beside the versions, the machine's report as the last
//! publication read it, marked good ([`REPORT`]): what the store says the
//! machine runs in the field ([`super::field`]). What a version
//! declares of whom its machine trusts and how it brakes (decision 0097) is
//! the project's, as its file says it now, held to the digest the kept
//! UKI's signed `.osrel` carries, and its version to the version that
//! `.osrel` names ([`atomos_update::release::Stated`]). A version is put in
//! place whole -- copied under a name nothing reads, each file
//! synced, and renamed -- and taken away whole
//! ([`atomos_removal::taken_away`]) -- so a store that was interrupted, or
//! could not remove a file, holds every version it names whole, or not at
//! all. Every decision taken from the directory's listing is the same in
//! whatever order the file system lists it, and none depends on the order
//! in which a directory's files are removed (CONTRIBUTING.md §5d rule 41).
//! One command uses the store at a time, holding its lock ([`Store::at`]).
//!
//! Beside the versions, what the velocity brake asks of a publication
//! (decision 0097): the manifest last signed and pushed, [`MANIFEST`] --
//! pushed again as it is, its statement unchanged, for as long as it is
//! taken; the one before it, [`BEFORE`], what an approval counts against;
//! one held back until approved, [`PLANNED`]; and each approval, under the
//! name a machine's writer asks for it by.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_config::warnings::{self, Warning};
use atomos_hardware::requirements::Requirements;
use atomos_modulekit::migration::names::Generation;
use atomos_modulekit::module::Module as _;
use atomos_syscall_process::replacement::{Attributes, Existing, Name, moved, replace};
use atomos_update::manifest::{Held, Manifest, Part};
use atomos_vault::administrator::Day;

/// What the record of a kept version's build is named after, beside its
/// UKI: `<version>.manifest.json`, as a build names it.
const RECORD: &str = "manifest.json";

/// What the boot loader a kept version's build wrote is named after, beside
/// its UKI: `<version>.loader.efi`, as a build names it.
const LOADER: &str = "loader.efi";

/// The report the machine said when a publication last read it settled on
/// a version -- marked good, as it is before anything is pushed and after
/// each hop -- kept as it said it: taken away before each push, so that a
/// report kept is never older than what the machine was last pushed.
pub(crate) const REPORT: &str = "report";

/// Where the versions of a machine are kept, in its keys directory.
pub(crate) const DIRECTORY: &str = "published";

/// The manifest last signed for the machine and pushed, or to be pushed:
/// what an approval of the brake names, by its SHA-256.
pub(crate) const MANIFEST: &str = "manifest";

/// A manifest held back until an approval names its acts (decision 0097).
pub(crate) const PLANNED: &str = "manifest.planned";

/// The manifest published before [`MANIFEST`]: what an approval of it
/// counts its acts against (decision 0097).
pub(crate) const BEFORE: &str = "manifest.before";

/// What a directory being filled is named after, beside its version: no
/// version's name ends so.
const STAGED: &str = ".new";

/// The lock a command holds on the store for as long as it uses it, in its
/// directory: no version's name, and none a prune takes away.
pub(crate) const LOCK: &str = "lock";

/// How long a publication waits for another command to let the store go:
/// one that holds it briefly is waited out, and one publishing to the
/// machine -- which holds it until each hop settled, up to an hour a hop --
/// is said, rather than waited on for hours.
pub(crate) const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// Where the record of the build of `version` is kept in the store at
/// `directory`: none where `version` is no version's name. Read without the
/// store's lock, as a version is put in place whole.
pub(crate) fn record_of(directory: &Path, version: &str) -> Option<PathBuf> {
    atomos_init::esp::is_version(version).then(|| beside_its_uki(directory, version, RECORD))
}

/// The versions kept of one machine, in a directory of its own, and the
/// lock on it, held for as long as this is.
#[derive(Debug)]
pub(crate) struct Store {
    /// The directory.
    at: PathBuf,
    /// The lock of [`LOCK`], taken: one command keeps, pushes and prunes
    /// at a time, so that no prune takes away a version another run just
    /// kept, and no two take the same version away at once.
    _lock: atomos_syscall_process::locked::Locked,
}

/// A version kept, and its generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Kept {
    /// The version, the moment of its build's locked inputs (Q-325 as
    /// amended): versions sort as moments.
    pub(crate) version: String,
    /// atomos's release, as its build's generation vector holds it.
    pub(crate) generation: Generation,
}

/// One push of a chain: a version, the version a machine is to run at
/// least to take it -- none for a version of the first generation kept --
/// and the version the chain ends at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Hop {
    /// The version pushed.
    pub(crate) version: String,
    /// The barrier the machine runs already, or a later version: what the
    /// manifest says it requires.
    pub(crate) requires: Option<String>,
    /// The version the chain ends at: the one asked for, whose hardware's
    /// requirements every hop is held to as well as its own (decision
    /// 0099), so that no machine takes a barrier it cannot leave.
    pub(crate) target: String,
}

impl Store {
    /// The store at `at`, made where it is not there yet: the directory's
    /// owner's alone -- and locked, waiting for another command to let it
    /// go for `wait` at most ([`crate::material::locked`]).
    ///
    /// # Errors
    ///
    /// The directory cannot be made, or made its owner's, or its lock
    /// cannot be taken or is held past `wait`.
    pub(crate) fn at(at: PathBuf, wait: std::time::Duration) -> Result<Self, Error> {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::create_dir_all(&at).with_context(|| format!("making {}", at.display()))?;
        #[expect(
            clippy::disallowed_methods,
            reason = "a person's command: the publication makes its own store its owner's alone"
        )]
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("making {} its owner's", at.display()))?;
        let lock = crate::material::locked(
            &at.join(LOCK),
            &format!("publishing the versions kept in {}", at.display()),
            wait,
        )?;
        Ok(Self { at, _lock: lock })
    }

    /// The directory: where the brake's manifests and approvals are, beside
    /// the versions.
    pub(crate) fn root(&self) -> &Path {
        &self.at
    }

    /// Where the file of `part` of `version` is kept.
    pub(crate) fn part(&self, version: &str, part: Part) -> PathBuf {
        self.at.join(version).join(part.file(version))
    }

    /// The files `version` is kept as, the finished build it is
    /// ([`finished`]): its system, its verity partition, its UKI, its boot
    /// loader and its build's record.
    pub(crate) fn finished(&self, version: &str) -> [PathBuf; 5] {
        finished(&self.part(version, Part::Uki))
    }

    /// Where the record of the build of `version` is kept, beside its UKI.
    pub(crate) fn record(&self, version: &str) -> PathBuf {
        beside_its_uki(&self.at, version, RECORD)
    }

    /// `report`, read of the machine settled on the version it runs, kept
    /// as [`REPORT`] as the machine said it -- a report has one way of being
    /// written -- replaced whole and durable ([`replace`]).
    ///
    /// # Errors
    ///
    /// What the file system said.
    pub(crate) fn reported(&self, report: &atomos_update::report::Report) -> Result<(), Error> {
        let at = self.at.join(REPORT);
        replace(
            &at,
            Attributes::mode(0o600),
            Existing::Replaced,
            |mut file| file.write_all(report.text().as_bytes()),
        )
        .with_context(|| format!("keeping the machine's report as {}", at.display()))
    }

    /// The report kept taken away, before a version is pushed: what the
    /// machine runs is not known here again until a publication reads it
    /// settled.
    ///
    /// # Errors
    ///
    /// What the file system said, but that there was none.
    pub(crate) fn unreported(&self) -> Result<(), Error> {
        let at = self.at.join(REPORT);
        match std::fs::remove_file(&at) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            removed => removed
                .map_err(Error::from)
                .and_then(|()| crate::material::synced(&self.at))
                .with_context(|| format!("taking {} away before the push", at.display())),
        }
    }

    /// The report kept ([`Store::reported`]), where there is one.
    ///
    /// # Errors
    ///
    /// A report that cannot be read, or is none.
    pub(crate) fn report(&self) -> Result<Option<atomos_update::report::Report>, Error> {
        let at = self.at.join(REPORT);
        let said = match std::fs::read(&at) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            said => said.with_context(|| format!("reading {}", at.display()))?,
        };
        atomos_update::report::read(&said)
            .map(Some)
            .with_context(|| format!("reading {}", at.display()))
    }

    /// The directory's entries by name, sorted out
    /// ([`atomos_removal::sorted_out`]): what earlier prunes left aside, and
    /// the rest -- each in order, whatever order the file system lists them
    /// in.
    ///
    /// # Errors
    ///
    /// The directory cannot be listed.
    fn listing(&self) -> Result<atomos_removal::Listing<String>, Error> {
        let listing = || format!("listing {}", self.at.display());
        let names = std::fs::read_dir(&self.at)
            .with_context(listing)?
            .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
            .collect::<std::io::Result<Vec<_>>>()
            .with_context(listing)?;
        Ok(atomos_removal::sorted_out(names))
    }

    /// The version kept under `name`: a directory whose record names it,
    /// and its generation. A directory still being filled, or anything
    /// else, is none; a version whose generation does not read is what was
    /// said of it, naming its directory.
    fn recorded(&self, name: &str) -> Option<Result<Kept, Error>> {
        let at = self.at.join(name);
        let record = std::fs::read_to_string(beside_its_uki(&self.at, name, RECORD)).ok()?;
        let version = atomos_engine::manifest::version(&record)?;
        (version == name).then(|| {
            let generation = generation(&record).with_context(|| {
                format!(
                    "{} keeps the version {version}, and its record's generation does not read",
                    at.display()
                )
            })?;
            Ok(Kept {
                version,
                generation,
            })
        })
    }

    /// Every version kept, oldest first: each directory whose record names
    /// it and its generation, in the order of their names, which versions
    /// sort as. A directory still being filled or taken away, or anything
    /// else there, is passed over; so is a version whose generation does not
    /// read, which is answered beside, said naming its directory and why
    /// ([`passed_over`]), as no chain can know where it stands.
    ///
    /// # Errors
    ///
    /// The directory cannot be listed.
    pub(crate) fn kept(&self) -> Result<(Vec<Kept>, Vec<Error>), Error> {
        let (mut kept, mut passed) = (Vec::new(), Vec::new());
        for name in &self.listing()?.rest {
            match self.recorded(name) {
                Some(Ok(one)) => kept.push(one),
                Some(Err(unread)) => passed.push(unread),
                None => {}
            }
        }
        Ok((kept, passed))
    }

    /// The finished build at `uki` kept: its three files, its boot loader
    /// and its record, under the version's name, copied, synced and put in
    /// place whole. Answers what is kept; a version kept already is kept as
    /// it is, where its UKI is this build's.
    ///
    /// # Errors
    ///
    /// The build's record names no version or carries no release; a version
    /// kept already whose UKI is another; or a file cannot be read, copied
    /// or put in place.
    pub(crate) fn keep(&self, uki: &Path) -> Result<Kept, Error> {
        let from = finished(uki);
        let record_at = &from[4];
        let record = std::fs::read_to_string(record_at)
            .with_context(|| format!("reading {}", record_at.display()))?;
        let version = atomos_engine::manifest::version(&record)
            .with_context(|| format!("{} names no version", record_at.display()))?;
        let generation =
            generation(&record).with_context(|| format!("reading {}", record_at.display()))?;
        let kept = Kept {
            version,
            generation,
        };
        let at = self.at.join(&kept.version);
        if self.record(&kept.version).is_file() {
            let kept_uki = self.part(&kept.version, Part::Uki);
            let [new, before] = [uki, kept_uki.as_path()].map(|path| {
                std::fs::read(path).with_context(|| format!("reading {}", path.display()))
            });
            if new? != before? {
                let kept_record = self.record(&kept.version);
                let kept_text = std::fs::read_to_string(&kept_record)
                    .with_context(|| format!("reading {}", kept_record.display()))?;
                anyhow::bail!(
                    "{} is another image of the version {} kept already, {}: two images of one \
                     version are told apart by nothing a machine orders by, so every machine \
                     would refuse the second -- {}",
                    uki.display(),
                    kept.version,
                    kept_uki.display(),
                    atomos_engine::manifest::told_apart(&record, &kept_text)
                );
            }
            return Ok(kept);
        }
        let staged = self.at.join(format!("{}{STAGED}", kept.version));
        atomos_removal::absent(&staged)?;
        std::fs::create_dir(&staged).with_context(|| format!("making {}", staged.display()))?;
        let to = finished(&staged.join(Part::Uki.file(&kept.version)));
        for (from, to) in from.iter().zip(to) {
            std::fs::copy(from, &to)
                .and_then(|_| std::fs::File::open(&to)?.sync_all())
                .with_context(|| format!("copying {} to {}", from.display(), to.display()))?;
        }
        crate::material::synced(&staged)?;
        // A directory moved, as rename(2) moves one: over an empty directory
        // at the version's name, never over one that holds anything.
        moved(Name::path(&staged), Name::path(&at), Existing::Replaced)
            .with_context(|| format!("putting {} in place", at.display()))?;
        crate::material::synced(&self.at)?;
        Ok(kept)
    }

    /// Every version kept taken away but each generation's barrier and
    /// `newest` ([`pruning`]): what a later chain may still need. What an
    /// earlier prune left aside is removed first, and each version is taken
    /// away whole ([`atomos_removal::taken_away`]) -- a version another
    /// command takes away at the same moment is as good as taken away.
    ///
    /// Answers what could not be done, each once, naming its path: a
    /// version left is kept a while longer and a directory left aside is
    /// read as none, and the next prune tries each again -- so nothing here
    /// fails a publication, whose push has succeeded by then.
    pub(crate) fn pruned(&self, newest: &str) -> Vec<anyhow::Error> {
        let listing = match self.listing() {
            Ok(listing) => listing,
            Err(unlisted) => return vec![unlisted],
        };
        let kept: Vec<Kept> = listing
            .rest
            .iter()
            .filter_map(|name| self.recorded(name)?.ok())
            .collect();
        let mut unpruned = std::collections::BTreeMap::new();
        let left = listing
            .left
            .iter()
            .map(|left| atomos_removal::absent(&self.at.join(left)));
        let taken = pruning(&kept, newest)
            .into_iter()
            .map(|version| atomos_removal::taken_away(&self.at.join(version)));
        for removed in left.chain(taken) {
            if let Err(refused) = removed {
                unpruned.entry(refused.path().to_owned()).or_insert(refused);
            }
        }
        unpruned.into_values().map(anyhow::Error::from).collect()
    }

    /// The manifest of the kept `hop` of the machine `machine` of `project`,
    /// following the publication `follows` ([`atomos_update::published`]):
    /// the root hash the UKI's command line names of the verity partition,
    /// each file's size and SHA-256, as kept, and what it needs of the
    /// machine's hardware -- its own build's requirements raised to those of
    /// the version the chain ends at, so that a machine that cannot carry
    /// that version refuses the first hop, never strands on a barrier
    /// (decision 0099) -- taken until `expires`, to be running by
    /// `deadline` where it has one (M9.63), declaring what the hop's
    /// own build recorded of whom its machine trusts and how it brakes,
    /// held to the digest its UKI's signed `.osrel` carries ([`stated`]):
    /// each version its own, whatever the project declares by now, so that
    /// a key renewed or an administrator added since never strands a
    /// machine behind a barrier (the coordinator's ruling of 2026-12-24).
    ///
    /// # Errors
    ///
    /// A file that cannot be read, a record that declares nothing or what
    /// does not read, a UKI whose `.osrel` names another version or another
    /// declaration than its record, or whose command line names no system
    /// its verity partition holds, or a record of the hop's or the target's
    /// that says nothing of the requirements.
    pub(crate) fn described(
        &self,
        (project, machine): (&str, &str),
        (hop, follows): (&Hop, Option<[u8; 32]>),
        (expires, deadline): (Day, Option<atomos_update::deadline::Deadline>),
    ) -> Result<Manifest, Error> {
        let [system_at, verity_at, uki] = Part::ALL.map(|part| self.part(&hop.version, part));
        let image = std::fs::read(&uki).with_context(|| format!("reading {}", uki.display()))?;
        let verity = std::fs::read(&verity_at)
            .with_context(|| format!("reading {}", verity_at.display()))?;
        let cmdline = atomos_image::uki::carried(&image, atomos_image::uki::Section::Cmdline)
            .map(String::from_utf8_lossy)
            .with_context(|| format!("{} carries no command line", uki.display()))?;
        let root_hash = atomos_image::verity::named(&cmdline, &verity)
            .and_then(|held| atomos_hexadecimal::decode::<[u8; 32]>(held.root_hash()).ok())
            .with_context(|| {
                format!(
                    "the command line of {} names no system {} holds",
                    uki.display(),
                    verity_at.display()
                )
            })?;
        let declared = self.declared(&hop.version)?;
        stated(&uki, &image, (&hop.version, &declared))?;
        let [system, verity, uki] = [&system_at, &verity_at, &uki].map(|path| held(path));
        let (system, verity, uki) = (system?, verity?, uki?);
        let [own, last] = [&hop.version, &hop.target].map(|version| self.required(version));
        let (own, last) = (own?, last?);
        let requirements = Requirements::new(
            &own.minimum.at_least(&last.minimum),
            &own.recommended.at_least(&last.recommended),
        );
        Ok(Manifest {
            project: project.to_owned(),
            machine: machine.to_owned(),
            version: hop.version.clone(),
            requires: hop.requires.clone(),
            follows,
            requirements,
            root_hash,
            system,
            verity,
            uki,
            expires,
            deadline,
            declared,
        })
    }

    /// That the machine `name`, which runs the kept `version`, runs the system
    /// kept under it: the root hash its report says is the one the kept UKI's
    /// signed command line names. Another is another image of the same version
    /// -- built from a lock list that moved apart from this one's, or beside
    /// other programs given by path -- which nothing pushed under that version
    /// would replace.
    ///
    /// # Errors
    ///
    /// The kept UKI cannot be read, or names another system.
    pub(crate) fn runs_kept(
        &self,
        name: &str,
        version: &str,
        root_hash: &[u8; 32],
    ) -> Result<(), Error> {
        let uki = self.part(version, Part::Uki);
        let image = std::fs::read(&uki).with_context(|| format!("reading {}", uki.display()))?;
        anyhow::ensure!(
            atomos_update::release::root_hash(&image).as_ref() == Some(root_hash),
            "{name} runs {version}, another system than {}: two images of one version are told \
             apart by nothing a machine orders by, so {name} refuses it -- its system was built \
             from other inputs under that version, a lock list that moved apart from this one's, \
             or from the same beside other programs given by path; an input \
             changed gives a later version once it is built on the lock list the running \
             version's build left, and the same inputs are built with the programs \
             the running one was",
            uki.display()
        );
        Ok(())
    }

    /// What the kept `version` declares of whom its machine trusts and how
    /// it brakes, as its build's record says.
    ///
    /// # Errors
    ///
    /// A record that cannot be read, declares nothing -- a build of a
    /// machine that takes no updates -- or what does not read.
    fn declared(&self, version: &str) -> Result<atomos_update::manifest::Declared, Error> {
        let at = self.record(version);
        let record =
            std::fs::read_to_string(&at).with_context(|| format!("reading {}", at.display()))?;
        let declaration = atomos_engine::manifest::declaration(&record).with_context(|| {
            format!(
                "{} declares nothing of whom the machine trusts, which every build of a machine \
                 that takes updates records -- take {} away and publish a build of the version \
                 again",
                at.display(),
                self.at.join(version).display()
            )
        })?;
        atomos_update::manifest::declaration(&declaration)
            .with_context(|| format!("reading what {} declares", at.display()))
    }

    /// What the kept `version` needs of a machine's hardware, as its build's
    /// record says.
    ///
    /// # Errors
    ///
    /// A record that cannot be read, or says nothing of the requirements.
    fn required(&self, version: &str) -> Result<Requirements, Error> {
        let at = self.record(version);
        let record =
            std::fs::read_to_string(&at).with_context(|| format!("reading {}", at.display()))?;
        atomos_engine::manifest::requirements(&record).with_context(|| {
            format!(
                "{} says nothing of what the version needs of a machine's hardware",
                at.display()
            )
        })
    }
}

/// That the UKI `image` at `path`, of the kept `version`, says in its
/// signed `.osrel` that it is `version` and was built with `declared` --
/// the administrators, the recovery key and the brake's limits its record
/// says: the writer of a machine holds a manifest's declaration to
/// that digest (decision 0097), so that none is signed it would refuse.
///
/// # Errors
///
/// A UKI that names no version, or another, or carries another
/// declaration's digest, or none.
fn stated(
    path: &Path,
    image: &[u8],
    (version, declared): (&str, &atomos_update::manifest::Declared),
) -> Result<(), Error> {
    // Where the version is kept: what is taken away, so that its build is
    // kept again ([`Store::keep`] keeps a version kept already as it is).
    let kept = path.parent().unwrap_or(path);
    let Some(atomos_update::release::Stated {
        version: Some(named),
        declaration,
    }) = atomos_update::release::Stated::of_uki(image)
    else {
        anyhow::bail!(
            "{} is an image without a version: its signed .osrel names none, and every build of \
             atomos writes the moment of its inputs there -- take {} away and publish a build of \
             the version again",
            path.display(),
            kept.display()
        );
    };
    anyhow::ensure!(
        named == version,
        "{} says it is {named}, and the version kept is {version}: take {} away and publish a \
         build of the version again",
        path.display(),
        kept.display()
    );
    let wanted = declared.declaration().digest();
    anyhow::ensure!(
        declaration == Some(wanted),
        "{} carries the declaration {} and its record declares {} -- the record kept beside it \
         is not this image's: take {} away and publish a build of the version again",
        path.display(),
        declaration.map_or_else(|| "none".to_owned(), atomos_hexadecimal::encode),
        atomos_hexadecimal::encode(wanted),
        kept.display()
    );
    Ok(())
}

/// The files of the finished build whose UKI is at `uki`, each named beside
/// it as a build names it: its system, its verity partition and the UKI
/// ([`Part::ALL`]), its boot loader and its record -- what a build writes,
/// and what a version is kept as.
pub(crate) fn finished(uki: &Path) -> [PathBuf; 5] {
    let ending = |name: String| name.trim_start_matches('.').to_owned();
    let [system, verity, own] = Part::ALL.map(|part| uki.with_extension(ending(part.file(""))));
    let [loader, record] = [LOADER, RECORD].map(|named| uki.with_extension(named));
    [system, verity, own, loader, record]
}

/// Where the file of the version `version` kept in the store at `store`
/// whose name ends in `ending` is: beside its UKI, named as a build names it
/// (`<version>.<ending>`).
fn beside_its_uki(store: &Path, version: &str, ending: &str) -> PathBuf {
    store.join(version).join(format!("{version}.{ending}"))
}

/// The warning of what a prune could not do, `refused`, after `machine`
/// settled on `version` ([`Store::pruned`]): the push succeeded, and is
/// said to have; what is left is kept a while longer, and tried again.
pub(crate) fn unpruned(machine: &str, version: &str, refused: &dyn std::error::Error) -> Warning {
    Warning::new(
        &warnings::NOT_PRUNED,
        format!(
            "{machine} runs {version}, pushed and marked good -- the push succeeded -- \
             and the store could not be pruned of what it no longer keeps: {}; every later \
             publication tries again",
            atomos_error::said(refused)
        ),
    )
}

/// The warning of a version kept whose generation does not read,
/// `unread` ([`Store::kept`]): passed over by the chain -- no hop is it,
/// and where it is a barrier, the chain does not know it -- and by the
/// prune, which never takes it away.
pub(crate) fn passed_over(unread: &dyn std::error::Error) -> Warning {
    Warning::new(
        &warnings::VERSION_PASSED_OVER,
        format!(
            "{}: passed over -- no hop is pushed from it and no prune takes it away; take it \
             away and publish a build of the version again",
            atomos_error::said(unread)
        ),
    )
}

/// The manifest published in `directory`, where there is one, kept beside
/// as [`BEFORE`] -- a copy, replaced whole and durable ([`replace`]): the
/// manifest stays where it is until the next is renamed over it.
///
/// # Errors
///
/// What the file system said.
pub(crate) fn kept_before(directory: &Path) -> Result<(), Error> {
    let published = directory.join(MANIFEST);
    if !published.is_file() {
        return Ok(());
    }
    let at = directory.join(BEFORE);
    replace(
        &at,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut file| std::io::copy(&mut std::fs::File::open(&published)?, &mut file).map(drop),
    )
    .with_context(|| format!("keeping {} as {}", published.display(), at.display()))
}

/// `signed`, a manifest, put in place in `directory` as [`MANIFEST`] --
/// the one there kept as [`BEFORE`] first -- or, `planned`, as [`PLANNED`],
/// which nothing pushes until an approval names it: replaced whole and
/// durable ([`replace`]).
///
/// # Errors
///
/// What the file system said.
pub(crate) fn put(directory: &Path, signed: &str, planned: bool) -> Result<(), Error> {
    if !planned {
        kept_before(directory)?;
    }
    let at = directory.join(if planned { PLANNED } else { MANIFEST });
    replace(
        &at,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut file| file.write_all(signed.as_bytes()),
    )
    .with_context(|| format!("putting {} in place", at.display()))
}

/// The size and SHA-256 of the file at `path`.
fn held(path: &Path) -> Result<Held, Error> {
    let reading = || format!("reading {}", path.display());
    let bytes = std::fs::metadata(path).with_context(reading)?.len();
    let digest = std::fs::File::open(path)
        .and_then(|mut file| atomos_engine::manifest::digest_of(&mut file))
        .with_context(reading)?;
    let sha256 = atomos_hexadecimal::decode::<[u8; 32]>(digest)
        .ok()
        .with_context(reading)?;
    Ok(Held { bytes, sha256 })
}

/// atomos's release of the build whose record is `record`: the entry of
/// its generation vector, read by the one reader of it.
///
/// # Errors
///
/// The text is no record, its release's carrier says no generation, or it
/// carries none.
fn generation(record: &str) -> Result<Generation, Error> {
    let updates = atomos_modules::updates::Updates.migrations();
    let vector = atomos_engine::manifest::generations(record, updates.components())
        .context("the text is no build's record")??;
    vector
        .get(atomos_modules::updates::RELEASE)
        .with_context(|| {
            let atomos_modulekit::migration::vector::Carrier::Package { name, .. } =
                atomos_modules::updates::RELEASE_CARRIER;
            format!("the build carries no {name}, which atomos's release is read from")
        })
}

/// The barrier of each generation of `kept`, oldest generation first: the
/// oldest version kept of each -- the same whatever order `kept` is in.
fn barriers(kept: &[Kept]) -> Vec<Kept> {
    let mut oldest: std::collections::BTreeMap<Generation, &Kept> =
        std::collections::BTreeMap::new();
    for one in kept {
        let barrier = oldest.entry(one.generation).or_insert(one);
        if one.version < barrier.version {
            *barrier = one;
        }
    }
    oldest.into_values().cloned().collect()
}

/// The versions of `kept` a prune takes away, oldest first: every one but
/// each generation's barrier and `newest` -- the same whatever order
/// `kept` is in.
fn pruning(kept: &[Kept], newest: &str) -> Vec<String> {
    let barriers = barriers(kept);
    let mut taken: Vec<String> = kept
        .iter()
        .filter(|kept| kept.version != newest && !barriers.contains(kept))
        .map(|kept| kept.version.clone())
        .collect();
    taken.sort_unstable();
    taken
}

/// The chain reads atomos's release's step rule by its skipping alone, over
/// the generations it keeps a barrier of: a floor or a denied release on
/// that row would go unread. So the row has neither, or atomos does not
/// compile.
const _: () = assert!(
    atomos_modules::generations::ATOMOS_RELEASE
        .floors
        .is_empty()
        && atomos_modules::generations::ATOMOS_RELEASE
            .denied
            .is_empty(),
    "atomos's release has no floor and no denied release: the publish chain reads its skipping \
     alone"
);

/// The pushes that bring a machine running `running` to `target`, which
/// `kept` holds: `target`, after the barrier it requires where the machine
/// runs an older version, after the barrier that one requires where the
/// machine runs an older version still -- each a version the machine takes
/// once the hop before it settled. A machine installed from a build older
/// than every version published is pushed its own generation's barrier
/// first, where the next generation's requires it.
///
/// # Errors
///
/// `target` is not kept, is not newer than what the machine runs, or
/// carries an older release of atomos than a version kept before it.
pub(crate) fn chain(kept: &[Kept], running: &str, target: &str) -> Result<Vec<Hop>, Error> {
    let barriers = barriers(kept);
    let asked = kept
        .iter()
        .find(|one| one.version == target)
        .with_context(|| format!("{target} is no version kept"))?;
    anyhow::ensure!(
        running < target,
        "the machine runs {running}, which is not older than {target}: nothing is pushed"
    );
    // A generation never goes back (Q-383): a version kept after one of a
    // newer release of atomos is no version a machine of that release may
    // take.
    if let Some(newer) = kept
        .iter()
        .filter(|one| one.version < asked.version && one.generation > asked.generation)
        .min_by_key(|one| &one.version)
    {
        anyhow::bail!(
            "{target} carries atomos's release {}, older than the release {} of {}, kept before \
             it: a release never goes back",
            asked.generation,
            newer.generation,
            newer.version
        );
    }
    // A version requires the barrier of the generation atomos's release's
    // step rule names, among the generations kept.
    let skipping = atomos_modules::generations::ATOMOS_RELEASE.skipping;
    let required = |of: &Kept| {
        barriers
            .iter()
            .position(|barrier| barrier.generation == of.generation)
            .and_then(|place| skipping.requires(place))
            .and_then(|before| barriers.get(before))
    };
    let hop = |of: &Kept| Hop {
        version: of.version.clone(),
        target: target.to_owned(),
        requires: required(of).map(|barrier| barrier.version.clone()),
    };
    let mut hops = vec![hop(asked)];
    let mut next = required(asked);
    while let Some(barrier) = next.filter(|barrier| barrier.version.as_str() > running) {
        hops.insert(0, hop(barrier));
        next = required(barrier);
    }
    Ok(hops)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{Just, Strategy as _, prop_assert_eq};

    use super::{Hop, Kept, chain};

    /// The deadline a kept hop's manifest is signed with in these tests: a
    /// security-critical version's.
    const DEADLINE: Option<atomos_update::deadline::Deadline> =
        Some(atomos_update::deadline::Deadline {
            at: jiff::Timestamp::constant(1_798_761_600, 0),
        });

    /// A record of `version`, its root carrying `base-files` at `release`
    /// where it names one: what a build writes beside its image
    /// ([`crate::slot::tests::a_record`]).
    fn record(version: &str, release: Option<&str>) -> String {
        atomos_engine::manifest::Manifest {
            version: version.to_owned(),
            packages: release
                .into_iter()
                .map(crate::slot::tests::base_files)
                .collect(),
            ..crate::slot::tests::a_record_of("gw")
        }
        .json()
    }

    /// The generation of atomos's release `major`.
    fn release(major: u32) -> atomos_modulekit::migration::names::Generation {
        atomos_modulekit::migration::names::Generation::of(&[major])
    }

    /// The record of the version kept at `at`, of what it needs of a
    /// machine -- `memory` at the minimum, and `cores` recommended -- and
    /// what it declares, `declared`: what a build writes beside its image.
    fn needing(
        at: &std::path::Path,
        (memory, cores): (u64, u32),
        declared: &atomos_update::manifest::Declared,
    ) {
        let level = |cores| atomos_hardware::requirements::Level {
            memory,
            cores,
            ..atomos_hardware::requirements::Level::default()
        };
        let requirements =
            atomos_hardware::requirements::Requirements::new(&level(1), &level(cores));
        std::fs::create_dir_all(at).expect("made");
        std::fs::write(
            recorded_in(at),
            atomos_engine::manifest::Manifest {
                requirements,
                declaration: declared.declaration().lines(),
                ..crate::slot::tests::a_record_of("gw")
            }
            .json(),
        )
        .expect("written");
    }

    /// Where the record of the version kept in its directory `version` is:
    /// beside its UKI, named as a build names it.
    fn recorded_in(version: &std::path::Path) -> std::path::PathBuf {
        let name = version
            .file_name()
            .and_then(|name| name.to_str())
            .expect("a version's directory");
        version.join(format!("{name}.{}", super::RECORD))
    }

    /// What a version declares where it admits an administrator alone, of a
    /// key of their own, from `today` for thirty days.
    fn declaring(today: atomos_vault::administrator::Day) -> atomos_update::manifest::Declared {
        let key = atomos_vault::administrator::PrivateKey::generate().expect("a key");
        atomos_update::manifest::Declared::administrators(vec![
            atomos_vault::administrator::Administrator {
                name: "nick".to_owned(),
                key: key.public().expect("public"),
                created: today,
                expires: today.days_later(30),
            },
        ])
    }

    /// The `os-release` of an image of `version` -- none where it names
    /// none -- that carries the digest of `declared` where there is one:
    /// what a build writes into the UKI's `.osrel`.
    fn released(
        version: Option<&str>,
        declared: Option<&atomos_update::manifest::Declared>,
    ) -> String {
        let version = version.map_or_else(String::new, |version| {
            format!("{}={version}\n", atomos_init::slot::VERSION)
        });
        let declaration = declared.map_or_else(String::new, |declared| {
            format!("{}\n", declared.declaration().release_line())
        });
        format!("ID=atomos\n{version}{declaration}")
    }

    /// The version `version` kept whole in `store` at `at` -- its system,
    /// its verity partition, its record declaring `declared` and a UKI
    /// whose command line names them, its `.osrel` `release`.
    fn kept_releasing(
        (store, at): (&super::Store, &std::path::Path),
        version: &str,
        (release, declared): (&str, &atomos_update::manifest::Declared),
    ) {
        use atomos_update::manifest::Part;
        let system: Vec<u8> = (0..4 * 4096u32)
            .map(|n| u8::try_from(n % 251).unwrap_or_default())
            .collect();
        let written = atomos_image::verity::write(&system, [7; 32]).expect("held");
        std::fs::create_dir_all(at.join(version)).expect("made");
        std::fs::write(store.part(version, Part::System), &system).expect("written");
        std::fs::write(store.part(version, Part::Verity), &written.partition).expect("written");
        std::fs::write(
            store.part(version, Part::Uki),
            crate::testing::enrolling::tests::an_image_released(release, &written.verity.cmdline()),
        )
        .expect("written");
        needing(&at.join(version), (1 << 30, 2), declared);
    }

    #[test]
    fn a_record_whose_declaration_has_a_line_changed_is_refused_by_its_image_s_digest() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("published");
        let store = super::Store::at(at.clone(), super::LOCK_WAIT).expect("made");
        let first = super::Hop {
            version: "20240101t0000z".to_owned(),
            requires: None,
            target: "20240101t0000z".to_owned(),
        };
        let today = atomos_vault::administrator::Day::today();
        let declared = declaring(today);
        let uki = store.part(&first.version, atomos_update::manifest::Part::Uki);
        let kept = at.join(&first.version);
        let wanted = atomos_hexadecimal::encode(declared.declaration().digest());
        let described = |release: &str, recorded| {
            kept_releasing((&store, &at), &first.version, (release, recorded));
            store
                .described(("office", "gw"), (&first, None), (today, DEADLINE))
                .map_err(|error| atomos_error::said(error.as_ref()))
        };
        // The record's lines with one line changed -- the administrator's
        // expiry moved on, as a renewal writes it -- over an image built with
        // the lines before: refused by the digest the image carries.
        let mut changed = declared.clone();
        changed.administrators[0].expires = today.days_later(300);
        let why = described(&released(Some(&first.version), Some(&declared)), &changed)
            .expect_err("a changed line");
        assert_eq!(
            why,
            format!(
                "{} carries the declaration {wanted} and its record declares {} -- the record \
                 kept beside it is not this image's: take {} away and publish a build of the \
                 version again",
                uki.display(),
                atomos_hexadecimal::encode(changed.declaration().digest()),
                kept.display()
            )
        );
        // The same lines: described.
        let manifest = described(&released(Some(&first.version), Some(&declared)), &declared)
            .expect("described");
        assert_eq!(manifest.declared, declared);
    }

    #[test]
    fn what_a_version_declares_is_its_own_record_s_held_to_what_its_image_says() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("published");
        let store = super::Store::at(at.clone(), super::LOCK_WAIT).expect("made");
        let hop = |version: &str| super::Hop {
            version: version.to_owned(),
            requires: None,
            target: version.to_owned(),
        };
        let today = atomos_vault::administrator::Day::today();
        let declared = declaring(today);
        let first = hop("20240101t0000z");
        let uki = store.part(&first.version, atomos_update::manifest::Part::Uki);
        let kept = at.join(&first.version);
        let described = |hop: &super::Hop, release: &str, recorded| {
            kept_releasing((&store, &at), &hop.version, (release, recorded));
            store
                .described(("office", "gw"), (hop, None), (today, DEADLINE))
                .map_err(|error| atomos_error::said(error.as_ref()))
        };
        // An image that names no version: nothing is described.
        let why =
            described(&first, &released(None, Some(&declared)), &declared).expect_err("no version");
        assert_eq!(
            why,
            format!(
                "{} is an image without a version: its signed .osrel names none, and every build \
                 of atomos writes the moment of its inputs there -- take {} away and publish a \
                 build of the version again",
                uki.display(),
                kept.display()
            )
        );
        // One that names another version than the one kept.
        let why = described(
            &first,
            &released(Some("20231201t0000z"), Some(&declared)),
            &declared,
        )
        .expect_err("another version");
        assert_eq!(
            why,
            format!(
                "{} says it is 20231201t0000z, and the version kept is 20240101t0000z: take {} \
                 away and publish a build of the version again",
                uki.display(),
                kept.display()
            )
        );
        // One built with no declaration, or another than its record's: both
        // digests said, and what to do.
        let wanted = atomos_hexadecimal::encode(declared.declaration().digest());
        let why = described(&first, &released(Some(&first.version), None), &declared)
            .expect_err("no declaration");
        assert_eq!(
            why,
            format!(
                "{} carries the declaration none and its record declares {wanted} -- the record \
                 kept beside it is not this image's: take {} away and publish a build of the \
                 version again",
                uki.display(),
                kept.display()
            )
        );
        let another = declaring(today);
        let why = described(
            &first,
            &released(Some(&first.version), Some(&another)),
            &declared,
        )
        .expect_err("another declaration");
        assert_eq!(
            why,
            format!(
                "{} carries the declaration {} and its record declares {wanted} -- the record \
                 kept beside it is not this image's: take {} away and publish a build of the \
                 version again",
                uki.display(),
                atomos_hexadecimal::encode(another.declaration().digest()),
                kept.display()
            )
        );
        // Its own version, built with what its record declares: described,
        // declaring it -- and a later version built after a key was renewed
        // declares its own, while the first still declares the first's, so
        // that a machine on the first takes the hop it can trust.
        let manifest = described(
            &first,
            &released(Some(&first.version), Some(&declared)),
            &declared,
        )
        .expect("described");
        assert_eq!(manifest.declared, declared);
        assert_eq!(manifest.version, first.version);
        let second = hop("20240201t0000z");
        let manifest = described(
            &second,
            &released(Some(&second.version), Some(&another)),
            &another,
        )
        .expect("described");
        assert_eq!(manifest.declared, another);
        let manifest = store
            .described(("office", "gw"), (&first, None), (today, DEADLINE))
            .expect("described");
        assert_eq!(manifest.declared, declared);
    }

    #[test]
    fn a_machine_runs_a_kept_version_only_as_the_system_kept_under_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("published");
        let store = super::Store::at(at.clone(), super::LOCK_WAIT).expect("made");
        let version = "20240101t0000z";
        let uki = store.part(version, atomos_update::manifest::Part::Uki);
        let runs = |root_hash: &[u8; 32]| {
            store
                .runs_kept("gw", version, root_hash)
                .map_err(|error| atomos_error::said(error.as_ref()))
        };
        // Nothing kept under the version: said.
        let why = runs(&[3; 32]).expect_err("nothing kept");
        assert!(
            why.starts_with(&format!("reading {}: ", uki.display())),
            "{why}"
        );
        let declared = declaring(atomos_vault::administrator::Day::of(
            std::time::SystemTime::now(),
        ));
        kept_releasing(
            (&store, &at),
            version,
            (&released(Some(version), Some(&declared)), &declared),
        );
        let root_hash = atomos_update::release::root_hash(&std::fs::read(&uki).expect("read"))
            .expect("a root hash");
        runs(&root_hash).expect("the system kept");
        assert_eq!(
            runs(&[3; 32]).expect_err("another system"),
            format!(
                "gw runs {version}, another system than {}: two images of one version are told \
                 apart by nothing a machine orders by, so gw refuses it -- its system was built \
                 from other inputs under that version, a lock list that moved apart from this \
                 one's, or from the same beside other programs given by path; an \
                 input changed gives a later version once it is built on the lock list the \
                 running version's build left, and the same inputs are built with the programs \
                 the running one was",
                uki.display()
            )
        );
    }

    /// Verifies: the record a reader asks for by its version
    /// ([`super::record_of`]) is the file the store keeps beside the
    /// version's UKI, `<version>/<version>.manifest.json`, as a build names
    /// it -- the one a publication writes and the vault's generations read
    /// -- and none for a name no version has. Technique: example.
    #[test]
    fn a_version_s_record_is_asked_where_the_store_keeps_it() {
        let at = std::path::Path::new("/store");
        assert_eq!(
            super::record_of(at, "20240101t0000z"),
            Some(super::beside_its_uki(at, "20240101t0000z", super::RECORD))
        );
        assert_eq!(
            super::record_of(at, "20240101t0000z"),
            Some(at.join("20240101t0000z/20240101t0000z.manifest.json"))
        );
        assert_eq!(super::record_of(at, "../etc"), None);
    }

    #[test]
    fn a_record_that_declares_nothing_or_what_does_not_read_describes_nothing() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("published");
        let store = super::Store::at(at.clone(), super::LOCK_WAIT).expect("made");
        let hop = super::Hop {
            version: "20240101t0000z".to_owned(),
            requires: None,
            target: "20240101t0000z".to_owned(),
        };
        let today = atomos_vault::administrator::Day::today();
        let declared = declaring(today);
        kept_releasing(
            (&store, &at),
            &hop.version,
            (&released(Some(&hop.version), Some(&declared)), &declared),
        );
        let record = super::beside_its_uki(&at, &hop.version, super::RECORD);
        let described = || {
            store
                .described(("office", "gw"), (&hop, None), (today, DEADLINE))
                .map_err(|error| atomos_error::said(error.as_ref()))
        };
        assert_eq!(described().expect("described").declared, declared);
        // A record that declares nothing -- of a machine that takes no
        // updates -- or what does not read: nothing is described.
        std::fs::write(&record, "{}").expect("written");
        let why = described().expect_err("declares nothing");
        assert_eq!(
            why,
            format!(
                "{} declares nothing of whom the machine trusts, which every build of a machine \
                 that takes updates records -- take {} away and publish a build of the version \
                 again",
                record.display(),
                at.join(&hop.version).display()
            )
        );
        std::fs::write(&record, r#"{"declaration": "brake nothing\n"}"#).expect("written");
        let why = described().expect_err("does not read");
        assert!(
            why.starts_with(&format!("reading what {} declares: ", record.display())),
            "{why}"
        );
    }

    #[test]
    fn a_manifest_is_described_of_files_that_hold_together_and_never_of_others() {
        use atomos_update::manifest::Part;
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("published");
        let store = super::Store::at(at.clone(), super::LOCK_WAIT).expect("made");
        let mut hop = super::Hop {
            version: "20240101t0000z".to_owned(),
            requires: None,
            target: "20240101t0000z".to_owned(),
        };
        let today = atomos_vault::administrator::Day::today();
        let declared = declaring(today);
        let described = || {
            store
                .described(("office", "gw"), (&hop, None), (today, DEADLINE))
                .map_err(|error| atomos_error::said(error.as_ref()))
        };
        let version = at.join(&hop.version);
        std::fs::create_dir(&version).expect("made");
        let file = |part: Part| store.part(&hop.version, part);
        std::fs::write(file(Part::Uki), b"no image").expect("written");
        let why = described().expect_err("no verity partition");
        assert!(why.starts_with("reading "), "{why}");
        let system: Vec<u8> = (0..4 * 4096u32)
            .map(|n| u8::try_from(n % 251).unwrap_or_default())
            .collect();
        let written = atomos_image::verity::write(&system, [7; 32]).expect("held");
        std::fs::write(file(Part::Verity), &written.partition).expect("written");
        let why = described().expect_err("no command line");
        assert!(why.contains(" carries no command line: "), "{why}");
        std::fs::write(
            file(Part::Uki),
            crate::testing::enrolling::tests::an_image_saying("root=/dev/nothing"),
        )
        .expect("written");
        let why = described().expect_err("no system");
        assert!(why.contains("names no system"), "{why}");
        std::fs::write(
            file(Part::Uki),
            crate::testing::enrolling::tests::an_image_released(
                &released(Some(&hop.version), Some(&declared)),
                &written.verity.cmdline(),
            ),
        )
        .expect("written");
        let record = super::beside_its_uki(&at, &hop.version, super::RECORD);
        let why = described().expect_err("no record");
        assert!(
            why.starts_with("reading ") && why.contains("20240101t0000z.manifest.json"),
            "{why}"
        );
        // A record that declares alone, of no requirements.
        let declaring = atomos_json::json!({ "declaration": declared.declaration().lines() });
        std::fs::write(&record, declaring.to_string()).expect("written");
        let why = described().expect_err("the system is not there");
        assert!(
            why.starts_with("reading ") && why.contains(&hop.version) && !why.contains("record"),
            "{why}"
        );
        std::fs::write(file(Part::System), &system).expect("written");
        let why = described().expect_err("no requirements");
        assert!(
            why.ends_with("says nothing of what the version needs of a machine's hardware"),
            "{why}"
        );
        needing(&version, (1 << 30, 2), &declared);
        let manifest = described().expect("described");
        assert_eq!(manifest.declared, declared);
        assert_eq!(
            (manifest.version.as_str(), manifest.system.bytes),
            ("20240101t0000z", system.len() as u64)
        );
        assert_eq!(
            (
                manifest.requirements.minimum.memory,
                manifest.requirements.recommended.cores
            ),
            (1 << 30, 2)
        );
        // A barrier on the way to a version that needs more: held to what
        // that version needs as well, so that a machine that cannot carry
        // it refuses the barrier and is never left on it.
        hop.target = "20250101t0000z".to_owned();
        let why = {
            let hop = hop.clone();
            store
                .described(("office", "gw"), (&hop, None), (today, DEADLINE))
                .map_err(|error| atomos_error::said(error.as_ref()))
                .expect_err("no target kept")
        };
        assert!(why.contains("20250101t0000z"), "{why}");
        needing(&at.join(&hop.target), (2 << 30, 1), &declared);
        // Following the publication the machine took last, as given.
        let manifest = store
            .described(("office", "gw"), (&hop, Some([7; 32])), (today, DEADLINE))
            .expect("described");
        assert_eq!(
            (
                manifest.requirements.minimum.memory,
                manifest.requirements.recommended.cores
            ),
            (2 << 30, 2)
        );
        assert_eq!(manifest.follows, Some([7; 32]));
    }

    /// Verifies: REQ-UPDATE-240. Technique: scenario. Oracle: specification.
    #[test]
    fn a_version_whose_generation_does_not_read_is_passed_over_and_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("published");
        let store = super::Store::at(at.clone(), super::LOCK_WAIT).expect("made");
        // One whose record carries no base-files, one of another version,
        // and one that reads.
        for (name, written) in [
            ("20240201t0000z", record("20240201t0000z", None)),
            ("20240301t0000z", record("20240401t0000z", None)),
            ("20240501t0000z", record("20240501t0000z", Some("13.8"))),
        ] {
            std::fs::create_dir(at.join(name)).expect("made");
            std::fs::write(super::beside_its_uki(&at, name, super::RECORD), written)
                .expect("written");
        }
        let (kept, passed) = store.kept().expect("listed");
        assert_eq!(
            kept.iter()
                .map(|kept| kept.version.as_str())
                .collect::<Vec<_>>(),
            ["20240501t0000z"]
        );
        // The one whose generation does not read is said, naming its
        // directory and why; the record of another version is no version.
        let said: Vec<(&str, String)> = passed
            .iter()
            .map(|unread| {
                let warning = super::passed_over(unread.as_ref());
                (warning.id(), warning.text)
            })
            .collect();
        assert_eq!(
            said,
            [(
                "version-passed-over",
                format!(
                    "{} keeps the version 20240201t0000z, and its record's generation does \
                     not read: the build carries no base-files, which atomos's release is \
                     read from: passed over -- no hop is pushed from it and no prune takes \
                     it away; take it away and publish a build of the version again",
                    at.join("20240201t0000z").display()
                )
            )]
        );
        // And no prune takes it away.
        assert!(store.pruned("20240501t0000z").is_empty());
        assert!(at.join("20240201t0000z").is_dir());
    }

    /// Verifies: REQ-UPDATE-195. Technique: decision-table (another image
    /// under a kept version of another configuration; the configuration
    /// changed and locked, a later version; the kept record unreadable).
    /// Oracle: specification.
    #[test]
    fn a_second_image_of_a_kept_version_is_refused_naming_the_input_that_differs() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let store = super::Store::at(at.join("published"), super::LOCK_WAIT).expect("made");
        let build = at.join("build");
        std::fs::create_dir(&build).expect("made");
        let uki = build.join("gw.efi");
        for ending in ["root.raw", "root-verity.raw", "efi", "loader.efi"] {
            std::fs::write(uki.with_extension(ending), ending).expect("written");
        }
        let configured_as = |version: &str, identity: &str| {
            atomos_engine::manifest::Manifest {
                version: version.to_owned(),
                release: "trixie".to_owned(),
                inputs: vec![atomos_engine::lock::Input {
                    name: "configuration".to_owned(),
                    identity: identity.to_owned(),
                    moment: 1_717_200_000,
                }],
                ..crate::slot::tests::a_record_of("gw")
            }
            .json()
        };
        let configured = |identity: &str| configured_as("20240601t0000z", identity);
        std::fs::write(
            uki.with_extension("manifest.json"),
            configured(&"a".repeat(64)),
        )
        .expect("written");
        assert_eq!(store.keep(&uki).expect("kept").version, "20240601t0000z");
        std::fs::write(uki.with_extension("efi"), "another efi").expect("written");
        let kept_at = at.join("published/20240601t0000z/20240601t0000z.efi");
        let refusal = format!(
            "{} is another image of the version 20240601t0000z kept already, {}: two images of \
             one version are told apart by nothing a machine orders by, so every machine would \
             refuse the second -- ",
            uki.display(),
            kept_at.display()
        );
        std::fs::write(
            uki.with_extension("manifest.json"),
            configured(&"b".repeat(64)),
        )
        .expect("written");
        let twin = atomos_error::said(store.keep(&uki).expect_err("a twin").as_ref());
        assert_eq!(
            twin,
            format!(
                "{refusal}configuration is {} in this build and {} in the one kept -- two lock \
                 lists that moved apart from one: build it again on the lock list the kept one's \
                 build left, which gives what changed a moment after every one it holds",
                "b".repeat(64),
                "a".repeat(64)
            )
        );
        // The configuration changed and locked is a later version: kept
        // beside the one before, never refused (roadmap M9.78).
        std::fs::write(
            uki.with_extension("manifest.json"),
            configured_as("20240601t0001z", &"b".repeat(64)),
        )
        .expect("written");
        assert_eq!(
            store.keep(&uki).expect("a later version").version,
            "20240601t0001z"
        );
        std::fs::write(
            uki.with_extension("manifest.json"),
            configured(&"b".repeat(64)),
        )
        .expect("written");
        // A kept record that cannot be read is said.
        let kept_record =
            super::beside_its_uki(&at.join("published"), "20240601t0000z", super::RECORD);
        let mode = |bits| {
            use std::os::unix::fs::PermissionsExt;
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test takes the reading of the record it just kept away"
            )]
            std::fs::set_permissions(&kept_record, std::fs::Permissions::from_mode(bits))
        };
        mode(0o000).expect("unreadable");
        let unread = atomos_error::said(store.keep(&uki).expect_err("unread").as_ref());
        assert!(
            unread.contains(&format!("reading {}", kept_record.display())),
            "{unread}"
        );
        mode(0o600).expect("readable");
    }

    #[test]
    fn an_input_changed_alone_is_kept_beside_the_one_before_as_the_version_it_gives() {
        // Technique: state transition -- the lock list a build left, then
        // its configuration changed alone, then its atomos, then its vault,
        // each advanced by the lock list's own rule and kept as the version
        // its inputs give. Oracle: the review of 2026-12-24, finding 5 --
        // each kept beside the one before, later, its record naming the
        // input that changed; none refused as a second image of a version.
        use atomos_engine::lock::{Kind, Lock};
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let store = super::Store::at(at.join("published"), super::LOCK_WAIT).expect("made");
        let uki = at.join("gw.efi");
        let digest = |byte: u8| atomos_hexadecimal::encode([byte; 32]);
        let first = Lock::default()
            .with(Kind::Configuration, "gw", &digest(1), 1_717_200_000)
            .with(Kind::Keys, "gw", &digest(2), 1_717_200_000)
            .with(Kind::Vault, "gw", &digest(3), 1_717_200_000)
            .built_by(&"e".repeat(40), 1_717_100_000);
        let changed = |name: &str, lock: Lock| match name {
            "configuration" => lock.with(Kind::Configuration, "gw", &digest(4), 1),
            "atomos" => lock.built_by(&"f".repeat(40), 1),
            _ => lock.with(Kind::Vault, "gw", &digest(5), 1),
        };
        let kept_as = |lock: &Lock, efi: &str| {
            let inputs = lock.inputs("gw");
            let version = atomos_engine::lock::version(&inputs).expect("a version");
            let record = atomos_engine::manifest::Manifest {
                version: version.clone(),
                release: "trixie".to_owned(),
                inputs,
                ..crate::slot::tests::a_record_of("gw")
            };
            std::fs::write(uki.with_extension("manifest.json"), record.json()).expect("written");
            for ending in ["root.raw", "root-verity.raw", "loader.efi"] {
                std::fs::write(uki.with_extension(ending), ending).expect("written");
            }
            std::fs::write(&uki, efi).expect("written");
            let kept = store.keep(&uki).expect("kept beside the one before");
            assert_eq!(kept.version, version);
            (version, record)
        };
        let (mut before, mut was) = kept_as(&first, "the first image");
        let mut lock = first;
        for name in ["configuration", "atomos", "vault"] {
            let later = changed(name, lock.clone()).advanced(&lock);
            let (version, record) = kept_as(&later, name);
            assert!(version > before, "{name}: {version} after {before}");
            let differing: Vec<&str> = record
                .inputs
                .iter()
                .filter(|input| !was.inputs.contains(input))
                .map(|input| input.name.as_str())
                .collect();
            assert_eq!(differing, [name]);
            (before, was, lock) = (version, record, later);
        }
        let (kept, passed) = store.kept().expect("listed");
        assert!(passed.is_empty(), "{passed:?}");
        let versions: Vec<String> = kept.into_iter().map(|kept| kept.version).collect();
        assert_eq!(versions.len(), 4, "{versions:?}");
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the directories this test made, closed to show what cannot be made"
    )]
    fn a_store_says_what_it_cannot_make_list_or_keep_and_passes_over_what_is_no_version() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        // A directory that is another's is never taken for the store.
        let others = super::Store::at("/".into(), super::LOCK_WAIT);
        let said = atomos_error::said(others.expect_err("root's").as_ref());
        assert!(said.starts_with("making / its owner's"), "{said}");
        let store = super::Store::at(at.join("published"), super::LOCK_WAIT).expect("made");
        // Passed over: a directory with no record, one whose record names
        // no release, and one whose record is of another version.
        for (name, written) in [
            ("20240101t0000z.new", None),
            ("20240201t0000z", Some(record("20240201t0000z", None))),
            (
                "20240301t0000z",
                Some(record("20240401t0000z", Some("13.8"))),
            ),
            (
                "20240501t0000z",
                Some(record("20240501t0000z", Some("13.8"))),
            ),
        ] {
            let version = at.join("published").join(name);
            std::fs::create_dir(&version).expect("made");
            if let Some(written) = written {
                std::fs::write(recorded_in(&version), written).expect("written");
            }
        }
        assert_eq!(
            store.kept().expect("listed").0,
            [super::Kept {
                version: "20240501t0000z".to_owned(),
                generation: release(13)
            }]
        );
        // A build to keep: its record must name its version and carry its
        // release.
        let build = at.join("build");
        std::fs::create_dir(&build).expect("made");
        let uki = build.join("gw.efi");
        let refused = |why: &str| {
            let said = atomos_error::said(store.keep(&uki).expect_err(why).as_ref());
            assert!(said.contains(why), "{said}");
        };
        refused("reading ");
        std::fs::write(uki.with_extension("manifest.json"), "{}").expect("written");
        refused("names no version");
        std::fs::write(
            uki.with_extension("manifest.json"),
            record("20240601t0000z", None),
        )
        .expect("written");
        refused("carries no base-files, which atomos's release is read from");
        // Its files: one not there is said, and what was staged of it is
        // taken away the next time.
        std::fs::write(
            uki.with_extension("manifest.json"),
            record("20240601t0000z", Some("13.8")),
        )
        .expect("written");
        refused("copying ");
        assert!(at.join("published/20240601t0000z.new").is_dir());
        // Its boot loader too: a version is kept as the finished build it is.
        for ending in ["root.raw", "root-verity.raw", "efi", "loader.efi"] {
            std::fs::write(uki.with_extension(ending), ending).expect("written");
        }
        // Where the version's own name is taken by something else, it is
        // not put in place over it.
        let taken = at.join("published/20240601t0000z");
        std::fs::create_dir_all(taken.join("something")).expect("made");
        refused("putting ");
        std::fs::remove_dir_all(&taken).expect("taken away");
        // What was staged and cannot be taken away is said.
        let staged = at.join("published/20240601t0000z.new");
        let locked = staged.join("locked");
        std::fs::create_dir_all(&locked).expect("made");
        std::fs::write(locked.join("held"), "").expect("written");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).expect("locked");
        refused("taking away ");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700))
            .expect("unlocked");
        let kept = store.keep(&uki).expect("kept");
        assert_eq!(kept.version, "20240601t0000z");
        // The same build kept again: kept as it is. Another image of the
        // same version is refused, never passed over for the one kept: no
        // machine could tell the two apart: here, of two builds that name
        // no input, as two versions given.
        assert_eq!(store.keep(&uki).expect("kept again").version, kept.version);
        std::fs::write(uki.with_extension("efi"), "another efi").expect("written");
        let twin = atomos_error::said(store.keep(&uki).expect_err("a twin").as_ref());
        assert!(
            twin.ends_with(
                "refuse the second -- neither was built from a lock list or a record: each was \
                 given its version"
            ),
            "{twin}"
        );
        let kept_uki = store.part(&kept.version, atomos_update::manifest::Part::Uki);
        std::fs::remove_file(&kept_uki).expect("taken away");
        refused(&format!("reading {}", kept_uki.display()));
        // A store whose directory is gone cannot be listed.
        std::fs::remove_dir_all(at.join("published")).expect("taken away");
        let unlisted = atomos_error::said(store.kept().expect_err("gone").as_ref());
        assert!(unlisted.starts_with("listing "), "{unlisted}");
        let unpruned = said_each(&store.pruned("x"));
        assert!(
            unpruned.len() == 1 && unpruned[0].starts_with("listing "),
            "{unpruned:?}"
        );
    }

    /// Each of `refused`, said.
    fn said_each(refused: &[anyhow::Error]) -> Vec<String> {
        refused
            .iter()
            .map(|refused| atomos_error::said(refused.as_ref()))
            .collect()
    }

    /// Every entry of the directory at `at`, by name, in order.
    fn entries(at: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(at)
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_version_is_taken_away_whole_and_what_cannot_be_is_said_and_tried_again() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |path: &std::path::Path, mode| {
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test sets the mode of the directories it just made"
            )]
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("set");
        };
        let (barrier, between, newest, next) = (
            "20240501t0000z",
            "20240601t0000z",
            "20240701t0000z",
            "20240801t0000z",
        );
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("published");
        let store = super::Store::at(at.clone(), super::LOCK_WAIT).expect("made");
        let recorded = |version: &str| {
            std::fs::create_dir(at.join(version)).expect("made");
            std::fs::write(
                super::beside_its_uki(&at, version, super::RECORD),
                record(version, Some("12.12")),
            )
            .expect("written");
        };
        for version in [barrier, between, newest] {
            recorded(version);
        }
        // One release: the first version its barrier, kept with the newest,
        // and what is between them goes. Its removal stops part of the way,
        // at a directory nothing may be removed from: whichever of its files
        // were removed before, it is out of its name, never a version half
        // there -- and that is said, and nothing more.
        let locked = at.join(between).join("locked");
        std::fs::create_dir(&locked).expect("made");
        std::fs::write(locked.join("held"), "").expect("written");
        mode(&locked, 0o500);
        let gone = at.join(format!("{between}.gone"));
        let held = said_each(&store.pruned(newest));
        assert!(
            held.len() == 1 && held[0].starts_with(&format!("taking away {}: ", gone.display())),
            "{held:?}"
        );
        let both = [barrier, newest].map(|version| super::Kept {
            version: version.to_owned(),
            generation: release(12),
        });
        assert_eq!(
            (entries(&at), store.kept().expect("listed").0),
            (
                vec![
                    barrier.to_owned(),
                    format!("{between}.gone"),
                    newest.to_owned(),
                    super::LOCK.to_owned()
                ],
                both.to_vec()
            )
        );
        // Every later prune tries it again, said once more where it still
        // cannot go, and does all else it is to do all the same.
        recorded(next);
        let still = said_each(&store.pruned(next));
        assert!(
            still.len() == 1 && still[0].starts_with(&format!("taking away {}: ", gone.display())),
            "{still:?}"
        );
        assert_eq!(
            entries(&at),
            [
                barrier.to_owned(),
                format!("{between}.gone"),
                next.to_owned(),
                super::LOCK.to_owned()
            ]
        );
        // Once it can go, it goes, and nothing is said.
        mode(&gone.join("locked"), 0o700);
        assert!(store.pruned(next).is_empty());
        assert_eq!(entries(&at), [barrier, next, super::LOCK]);
        // A version that cannot be renamed is said, and stays whole.
        let last = "20240901t0000z";
        recorded(last);
        mode(&at, 0o500);
        let unmoved = said_each(&store.pruned(last));
        mode(&at, 0o700);
        assert!(
            unmoved.len() == 1
                && unmoved[0].starts_with(&format!("moving {} aside: ", at.join(next).display())),
            "{unmoved:?}"
        );
        assert_eq!(entries(&at), [barrier, next, last, super::LOCK]);
    }

    #[test]
    fn what_a_prune_could_not_do_is_warned_of_saying_that_the_push_succeeded() {
        let refused =
            anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
                .context("taking away /keys/published/20240601t0000z.gone");
        let warning = super::unpruned("gw", "20240701t0000z", refused.as_ref());
        assert_eq!(
            (warning.id(), warning.text.as_str()),
            (
                "not-pruned",
                "gw runs 20240701t0000z, pushed and marked good -- the push succeeded \
                 -- and the store could not be pruned of what it no longer keeps: taking away \
                 /keys/published/20240601t0000z.gone: permission denied; every later \
                 publication tries again"
            )
        );
    }

    #[test]
    fn one_command_uses_a_store_at_a_time_and_another_is_told_which_lock_holds_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("published");
        let store = super::Store::at(at.clone(), std::time::Duration::ZERO).expect("taken");
        let held = super::Store::at(at.clone(), std::time::Duration::ZERO).expect_err("held");
        let said = atomos_error::said(held.as_ref());
        assert!(
            said.starts_with(&format!(
                "{} is held by another command publishing the versions kept in {}, and was not \
                 let go within 0 seconds",
                at.join(super::LOCK).display(),
                at.display()
            )),
            "{said}"
        );
        // Waited for, and taken once it is let go: let go while the second
        // waits for it, answered by the kernel's own wait.
        let again = crate::material::tests::let_go_while_waited(store, || {
            super::Store::at(at.clone(), super::LOCK_WAIT)
        })
        .expect("taken once let go");
        drop(again);
        super::Store::at(at, std::time::Duration::ZERO).expect("let go, and taken again");
    }

    #[test]
    fn a_manifest_that_cannot_be_kept_before_or_put_in_place_is_said() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let read = |file: &str| std::fs::read_to_string(at.join(file)).expect("there");
        // Nothing published yet: nothing to keep before.
        super::kept_before(at).expect("nothing to keep");
        assert!(!at.join(super::BEFORE).exists());
        std::fs::write(at.join(super::MANIFEST), "published").expect("written");
        // A directory nothing is written into: said, nothing changed.
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes its own temporary directory to provoke a refusal"
        )]
        std::fs::set_permissions(at, std::fs::Permissions::from_mode(0o500)).expect("locked");
        let unkept = super::kept_before(at).err();
        let unput = super::put(at, "planned", true).err();
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens its own directory again for cleanup"
        )]
        std::fs::set_permissions(at, std::fs::Permissions::from_mode(0o700)).expect("unlocked");
        let said =
            |error: Option<anyhow::Error>| atomos_error::said(error.expect("refused").as_ref());
        let unkept = said(unkept);
        assert!(unkept.starts_with("keeping "), "{unkept}");
        let unput = said(unput);
        assert!(unput.starts_with("putting "), "{unput}");
        assert_eq!(read(super::MANIFEST), "published");
        // Written: the one before kept beside, the new one in its place.
        super::put(at, "next", false).expect("put");
        assert_eq!(
            (read(super::BEFORE), read(super::MANIFEST)),
            ("published".to_owned(), "next".to_owned())
        );
    }

    fn kept(list: &[(&str, u32)]) -> Vec<Kept> {
        list.iter()
            .map(|&(version, major)| Kept {
                version: version.to_owned(),
                generation: release(major),
            })
            .collect()
    }

    fn hop(version: &str, requires: Option<&str>, target: &str) -> Hop {
        Hop {
            version: version.to_owned(),
            requires: requires.map(str::to_owned),
            target: target.to_owned(),
        }
    }

    /// Three generations, each barrier the first of its release, and a
    /// version after each.
    const STORE: &[(&str, u32)] = &[
        ("20260101t0000z", 13),
        ("20260201t0000z", 13),
        ("20270101t0000z", 14),
        ("20270201t0000z", 14),
        ("20290101t0000z", 15),
        ("20290201t0000z", 15),
    ];

    #[test]
    fn a_version_of_the_generation_that_runs_or_the_next_is_one_push() {
        let kept = kept(STORE);
        // Within a generation: required, the barrier before -- none for
        // the first.
        assert_eq!(
            chain(&kept, "20260115t0000z", "20260201t0000z").expect("a chain"),
            [hop("20260201t0000z", None, "20260201t0000z")]
        );
        // The next generation, from anywhere in the one before.
        assert_eq!(
            chain(&kept, "20260115t0000z", "20270201t0000z").expect("a chain"),
            [hop(
                "20270201t0000z",
                Some("20260101t0000z"),
                "20270201t0000z"
            )]
        );
        assert_eq!(
            chain(&kept, "20270115t0000z", "20290201t0000z").expect("a chain"),
            [hop(
                "20290201t0000z",
                Some("20270101t0000z"),
                "20290201t0000z"
            )]
        );
    }

    /// Verifies: REQ-MIGRATIONS-7. Technique: scenario. Oracle: specification.
    #[test]
    fn a_machine_generations_behind_is_pushed_each_barrier_in_turn() {
        let kept = kept(STORE);
        assert_eq!(
            chain(&kept, "20260115t0000z", "20290201t0000z").expect("a chain"),
            [
                hop("20270101t0000z", Some("20260101t0000z"), "20290201t0000z"),
                hop("20290201t0000z", Some("20270101t0000z"), "20290201t0000z"),
            ]
        );
        // The barrier asked for itself: no hop twice.
        assert_eq!(
            chain(&kept, "20260115t0000z", "20290101t0000z").expect("a chain"),
            [
                hop("20270101t0000z", Some("20260101t0000z"), "20290101t0000z"),
                hop("20290101t0000z", Some("20270101t0000z"), "20290101t0000z"),
            ]
        );
        // A machine installed from a build older than every version kept:
        // the first generation's barrier first, which the next requires.
        assert_eq!(
            chain(&kept, "20250101t0000z", "20270201t0000z").expect("a chain"),
            [
                hop("20260101t0000z", None, "20270201t0000z"),
                hop("20270201t0000z", Some("20260101t0000z"), "20270201t0000z"),
            ]
        );
        assert_eq!(
            chain(&kept, "20250101t0000z", "20260201t0000z").expect("a chain"),
            [hop("20260201t0000z", None, "20260201t0000z")]
        );
    }

    #[test]
    fn a_version_not_kept_not_newer_or_of_an_older_release_is_no_chain() {
        let kept = kept(STORE);
        let refused = chain(&kept, "20260115t0000z", "20280101t0000z").expect_err("not kept");
        let said = atomos_error::said(refused.as_ref());
        assert!(said.contains("is no version kept"), "{said}");
        for running in ["20270201t0000z", "20280101t0000z"] {
            let refused = chain(&kept, running, "20270201t0000z").expect_err("not newer");
            let said = atomos_error::said(refused.as_ref());
            assert!(
                said.contains("which is not older than 20270201t0000z"),
                "{said}"
            );
        }
        let back = self::kept(&[
            ("20260101t0000z", 13),
            ("20270101t0000z", 14),
            ("20270301t0000z", 13),
        ]);
        let refused = chain(&back, "20270201t0000z", "20270301t0000z").expect_err("goes back");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.contains(
                "20270301t0000z carries atomos's release 13, older than the release 14 of \
                 20270101t0000z, kept before it: a release never goes back"
            ),
            "{said}"
        );
    }

    /// Verifies: REQ-UPDATE-267. Technique: partition -- a build's UKI under
    /// its build's name, and a version's kept. Oracle: specification -- a
    /// finished build's files beside its UKI, as `atomos build` names them.
    #[test]
    fn a_finished_build_is_its_five_files_named_beside_its_uki() {
        let named = |uki: &str| {
            super::finished(std::path::Path::new(uki)).map(|path| path.display().to_string())
        };
        assert_eq!(
            named("out/gw.efi"),
            [
                "out/gw.root.raw",
                "out/gw.root-verity.raw",
                "out/gw.efi",
                "out/gw.loader.efi",
                "out/gw.manifest.json"
            ]
        );
        let directory = tempfile::tempdir().expect("a directory");
        let store = super::Store::at(directory.path().join("published"), super::LOCK_WAIT)
            .expect("the store");
        assert_eq!(
            store.finished("20240101t0000z"),
            super::finished(
                &directory
                    .path()
                    .join("published/20240101t0000z/20240101t0000z.efi")
            )
        );
        assert_eq!(
            store.finished("20240101t0000z")[4],
            store.record("20240101t0000z")
        );
    }

    #[test]
    fn barriers_are_the_oldest_of_each_release_and_kept_when_the_rest_goes() {
        let barriers = kept(&[
            ("20260101t0000z", 13),
            ("20270101t0000z", 14),
            ("20290101t0000z", 15),
        ]);
        assert_eq!(super::barriers(&kept(STORE)), barriers);
        // Newest first, as no listing gives them and as one may: the same.
        let mut reversed = kept(STORE);
        reversed.reverse();
        assert_eq!(super::barriers(&reversed), barriers);
        assert_eq!(
            super::pruning(&reversed, "20290201t0000z"),
            ["20260201t0000z", "20270201t0000z"]
        );
        assert_eq!(super::barriers(&[]), Vec::new());
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn what_a_prune_takes_and_a_chain_pushes_is_the_same_in_every_order(
            (kept, listed) in proptest::collection::btree_map(0_u16..64, 0_u32..3, 1..12)
                .prop_map(|kept| {
                    kept.into_iter()
                        .map(|(at, step)| Kept {
                            version: format!("{at:04}"),
                            generation: release(13 + step),
                        })
                        .collect::<Vec<_>>()
                })
                .prop_flat_map(|kept| (Just(kept.clone()), Just(kept).prop_shuffle()))
        ) {
            let newest = kept.last().map_or_default(|newest| newest.version.clone());
            let barriers = super::barriers(&kept);
            let taken = super::pruning(&kept, &newest);
            prop_assert_eq!(&super::barriers(&listed), &barriers);
            prop_assert_eq!(&super::pruning(&listed, &newest), &taken);
            prop_assert_eq!(
                chain(&listed, "", &newest).ok(),
                chain(&kept, "", &newest).ok()
            );
            // Each version is taken, or a barrier, or the newest: one of
            // the three, and the barrier the oldest of its release.
            for one in &kept {
                let barrier = barriers.contains(one);
                prop_assert_eq!(
                    taken.contains(&one.version),
                    !barrier && one.version != newest,
                    "{:?}",
                    one
                );
                prop_assert_eq!(
                    barrier,
                    kept.iter()
                        .filter(|other| other.generation == one.generation)
                        .all(|other| other.version >= one.version)
                );
            }
        }
    }
}
