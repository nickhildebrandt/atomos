// SPDX-License-Identifier: Apache-2.0

//! The versions `atomos publish` keeps of a machine (decision 0098), and
//! the chain of them a machine is pushed along.
//!
//! A version is of a *generation*: the Debian release its root was laid
//! from, as its build's record says. Debian is upgraded one release at a
//! time, and so is a machine: a version of one generation is taken only by
//! a machine that runs the generation before it or this one. The first
//! version published of each generation is its *barrier*, kept for as long
//! as the store is: a machine further behind is pushed each barrier in
//! turn, each signed again as it is pushed, before the version asked for.
//! Generations are ordered by when their barrier was built -- a later
//! build never lays an older release -- so no list of Debian's releases is
//! needed here.
//!
//! Each version is kept in a directory of its name: its three files under
//! the names a machine asks for, and its build's record. A version is put
//! in place whole -- copied under a name nothing reads, each file synced,
//! and renamed -- so a store that was interrupted holds every version it
//! names whole, or not at all.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use atomos_hardware::requirements::Requirements;
use atomos_update::manifest::{Held, Manifest, Part};
use atomos_vault::administrator::Day;

/// The record of a kept version's build, in its directory.
const RECORD: &str = "record.json";

/// What a directory being filled is named after, beside its version: no
/// version's name ends so.
const STAGED: &str = ".new";

/// The versions kept of one machine, in a directory of its own.
#[derive(Debug)]
pub(crate) struct Store {
    /// The directory.
    at: PathBuf,
}

/// A version kept, and its generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Kept {
    /// The version, its build's moment (Q-325): versions sort as moments.
    pub(crate) version: String,
    /// The Debian release its root was laid from, by its codename.
    pub(crate) release: String,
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
    /// owner's alone.
    ///
    /// # Errors
    ///
    /// The directory cannot be made, or made its owner's.
    pub(crate) fn at(at: PathBuf) -> Result<Self> {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::create_dir_all(&at).with_context(|| format!("making {}", at.display()))?;
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("making {} its owner's", at.display()))?;
        Ok(Self { at })
    }

    /// Where the file of `part` of `version` is kept.
    pub(crate) fn part(&self, version: &str, part: Part) -> PathBuf {
        self.at.join(version).join(part.file(version))
    }

    /// Every version kept, oldest first: each directory whose record names
    /// it and its release. A directory still being filled, or anything
    /// else there, is passed over.
    ///
    /// # Errors
    ///
    /// The directory cannot be listed.
    pub(crate) fn kept(&self) -> Result<Vec<Kept>> {
        let listing = std::fs::read_dir(&self.at)
            .with_context(|| format!("listing {}", self.at.display()))?;
        let mut kept = Vec::new();
        for entry in listing {
            let entry = entry.with_context(|| format!("listing {}", self.at.display()))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(record) = std::fs::read_to_string(entry.path().join(RECORD)) else {
                continue;
            };
            let (Some(version), Some(release)) = (
                atomos_engine::manifest::version(&record),
                atomos_engine::manifest::release(&record),
            ) else {
                continue;
            };
            if version == name {
                kept.push(Kept { version, release });
            }
        }
        kept.sort_by(|one, other| one.version.cmp(&other.version));
        Ok(kept)
    }

    /// The finished build at `uki` kept: its three files and its record,
    /// copied, synced and put in place whole. Answers what is kept; a
    /// version kept already is kept as it is.
    ///
    /// # Errors
    ///
    /// The build's record names no version or no release, or a file cannot
    /// be copied or put in place.
    pub(crate) fn keep(&self, uki: &Path) -> Result<Kept> {
        let record_at = uki.with_extension("manifest.json");
        let record = std::fs::read_to_string(&record_at)
            .with_context(|| format!("reading {}", record_at.display()))?;
        let version = atomos_engine::manifest::version(&record)
            .with_context(|| format!("{} names no version", record_at.display()))?;
        let release = atomos_engine::manifest::release(&record).with_context(|| {
            format!(
                "{} names no Debian release, which a version's generation is",
                record_at.display()
            )
        })?;
        let kept = Kept { version, release };
        let at = self.at.join(&kept.version);
        if at.join(RECORD).is_file() {
            return Ok(kept);
        }
        let staged = self.at.join(format!("{}{STAGED}", kept.version));
        if staged.exists() {
            std::fs::remove_dir_all(&staged)
                .with_context(|| format!("taking away {}", staged.display()))?;
        }
        std::fs::create_dir(&staged).with_context(|| format!("making {}", staged.display()))?;
        let from = [
            uki.with_extension("root.raw"),
            uki.with_extension("root-verity.raw"),
            uki.to_path_buf(),
        ];
        let to = Part::ALL.map(|part| staged.join(part.file(&kept.version)));
        for (from, to) in from
            .iter()
            .zip(&to)
            .chain([(&record_at, &staged.join(RECORD))])
        {
            std::fs::copy(from, to)
                .and_then(|_| std::fs::File::open(to)?.sync_all())
                .with_context(|| format!("copying {} to {}", from.display(), to.display()))?;
        }
        crate::material::synced(&staged)?;
        std::fs::rename(&staged, &at)
            .with_context(|| format!("putting {} in place", at.display()))?;
        crate::material::synced(&self.at)?;
        Ok(kept)
    }

    /// Every version kept taken away but each generation's barrier and
    /// `newest`: what a later chain may still need.
    ///
    /// # Errors
    ///
    /// The store cannot be listed, or a version taken away.
    pub(crate) fn pruned(&self, newest: &str) -> Result<()> {
        let kept = self.kept()?;
        let barriers = barriers(&kept);
        for gone in kept
            .iter()
            .filter(|kept| kept.version != newest && !barriers.contains(kept))
        {
            let at = self.at.join(&gone.version);
            std::fs::remove_dir_all(&at)
                .with_context(|| format!("taking away {}", at.display()))?;
        }
        Ok(())
    }

    /// The manifest of the kept `hop` of the machine `machine` of `project`:
    /// the root hash the UKI's command line names of the verity partition,
    /// each file's size and SHA-256, as kept, and what it needs of the
    /// machine's hardware -- its own build's requirements raised to those of
    /// the version the chain ends at, so that a machine that cannot carry
    /// that version refuses the first hop, never strands on a barrier
    /// (decision 0099) -- taken until `expires`.
    ///
    /// # Errors
    ///
    /// A file that cannot be read, a UKI whose command line names no system
    /// its verity partition holds, or a record of the hop's or the
    /// target's that says nothing of the requirements.
    pub(crate) fn described(
        &self,
        (project, machine): (&str, &str),
        hop: &Hop,
        expires: Day,
    ) -> Result<Manifest> {
        let [system_at, verity_at, uki] = Part::ALL.map(|part| self.part(&hop.version, part));
        let image = std::fs::read(&uki).with_context(|| format!("reading {}", uki.display()))?;
        let verity = std::fs::read(&verity_at)
            .with_context(|| format!("reading {}", verity_at.display()))?;
        let cmdline = atomos_image::uki::carried(&image, atomos_image::uki::Section::Cmdline)
            .map(String::from_utf8_lossy)
            .with_context(|| format!("{} carries no command line", uki.display()))?;
        let root_hash = atomos_image::verity::named(&cmdline, &verity)
            .and_then(|held| hex::decode(held.root_hash()).ok())
            .and_then(|root| <[u8; 32]>::try_from(root).ok())
            .with_context(|| {
                format!(
                    "the command line of {} names no system {} holds",
                    uki.display(),
                    verity_at.display()
                )
            })?;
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
            requirements,
            root_hash,
            system,
            verity,
            uki,
            expires,
            purpose: atomos_update::manifest::Purpose::Update,
        })
    }

    /// What the kept `version` needs of a machine's hardware, as its build's
    /// record says.
    ///
    /// # Errors
    ///
    /// A record that cannot be read, or says nothing of the requirements.
    fn required(&self, version: &str) -> Result<Requirements> {
        let at = self.at.join(version).join(RECORD);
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

/// The size and SHA-256 of the file at `path`.
fn held(path: &Path) -> Result<Held> {
    let reading = || format!("reading {}", path.display());
    let bytes = std::fs::metadata(path).with_context(reading)?.len();
    let digest = std::fs::File::open(path)
        .and_then(|mut file| atomos_engine::manifest::digest_of(&mut file))
        .with_context(reading)?;
    let sha256 = hex::decode(digest)
        .ok()
        .and_then(|digest| <[u8; 32]>::try_from(digest).ok())
        .with_context(reading)?;
    Ok(Held { bytes, sha256 })
}

/// The barrier of each generation of `kept`, oldest first: the first
/// version kept of each release.
fn barriers(kept: &[Kept]) -> Vec<Kept> {
    let mut out: Vec<Kept> = Vec::new();
    for one in kept {
        if !out.iter().any(|barrier| barrier.release == one.release) {
            out.push(one.clone());
        }
    }
    out
}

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
/// `target` is not kept, or is not newer than what the machine runs.
pub(crate) fn chain(kept: &[Kept], running: &str, target: &str) -> Result<Vec<Hop>> {
    let barriers = barriers(kept);
    anyhow::ensure!(
        kept.iter().any(|one| one.version == target),
        "{target} is no version kept"
    );
    anyhow::ensure!(
        running < target,
        "the machine runs {running}, which is not older than {target}: nothing is pushed"
    );
    // A version's generation is the last barrier not after it; it requires
    // the barrier of the generation before.
    let hop = |version: &str| Hop {
        version: version.to_owned(),
        target: target.to_owned(),
        requires: barriers
            .iter()
            .rposition(|barrier| barrier.version.as_str() <= version)
            .and_then(|of| of.checked_sub(1))
            .and_then(|before| barriers.get(before))
            .map(|barrier| barrier.version.clone()),
    };
    let mut hops = vec![hop(target)];
    while let Some(required) = hops
        .first()
        .and_then(|first| first.requires.clone())
        .filter(|required| required.as_str() > running)
    {
        hops.insert(0, hop(&required));
    }
    Ok(hops)
}

#[cfg(test)]
mod tests {
    /// A record of `version`, its root laid from `release` where it names
    /// one: what a build writes beside its image
    /// ([`crate::slot::tests::a_record`]).
    fn record(version: &str, release: Option<&str>) -> String {
        atomos_engine::manifest::Manifest {
            version: version.to_owned(),
            release: release.unwrap_or_default().to_owned(),
            ..crate::slot::tests::a_record_of("gw")
        }
        .json()
    }

    /// The record of the version kept at `at`, of what it needs of a
    /// machine: `memory` at the minimum, and `cores` recommended.
    fn needing(at: &std::path::Path, memory: u64, cores: u32) {
        let level = |cores| atomos_hardware::requirements::Level {
            memory,
            cores,
            ..atomos_hardware::requirements::Level::default()
        };
        let requirements =
            atomos_hardware::requirements::Requirements::new(&level(1), &level(cores));
        std::fs::create_dir_all(at).expect("made");
        std::fs::write(
            at.join(super::RECORD),
            atomos_engine::manifest::Manifest {
                requirements,
                ..crate::slot::tests::a_record_of("gw")
            }
            .json(),
        )
        .expect("written");
    }

    #[test]
    fn a_manifest_is_described_of_files_that_hold_together_and_never_of_others() {
        use atomos_update::manifest::Part;
        let directory = tempfile::tempdir().expect("a directory");
        let store = super::Store::at(directory.path().join("published")).expect("made");
        let mut hop = super::Hop {
            version: "20240101T0000Z".to_owned(),
            requires: None,
            target: "20240101T0000Z".to_owned(),
        };
        let today = atomos_vault::administrator::Day::of(std::time::SystemTime::now());
        let described = || {
            store
                .described(("office", "gw"), &hop, today)
                .map_err(|error| atomos_journal::said(error.as_ref()))
        };
        let version = directory.path().join("published").join(&hop.version);
        std::fs::create_dir(&version).expect("made");
        let file = |part: Part| store.part(&hop.version, part);
        std::fs::write(file(Part::Uki), b"no image").expect("written");
        let why = described().expect_err("no verity partition");
        assert!(why.starts_with("reading "), "{why}");
        let system: Vec<u8> = (0..4 * 4096u32)
            .map(|n| u8::try_from(n % 251).unwrap_or_default())
            .collect();
        let written = atomos_image::verity::write(&system, [7; 32], [9; 16]).expect("held");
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
            crate::testing::enrolling::tests::an_image_saying(&written.verity.cmdline()),
        )
        .expect("written");
        let why = described().expect_err("the system is not there");
        assert!(
            why.starts_with("reading ") && why.contains(&hop.version) && !why.contains("record"),
            "{why}"
        );
        std::fs::write(file(Part::System), &system).expect("written");
        let why = described().expect_err("no record");
        assert!(
            why.starts_with("reading ") && why.contains("record.json"),
            "{why}"
        );
        std::fs::write(version.join(super::RECORD), "{}").expect("written");
        let why = described().expect_err("no requirements");
        assert!(
            why.ends_with("says nothing of what the version needs of a machine's hardware"),
            "{why}"
        );
        needing(&version, 1 << 30, 2);
        let manifest = described().expect("described");
        assert_eq!(
            (manifest.version.as_str(), manifest.system.bytes),
            ("20240101T0000Z", system.len() as u64)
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
        hop.target = "20250101T0000Z".to_owned();
        let why = {
            let hop = hop.clone();
            store
                .described(("office", "gw"), &hop, today)
                .map_err(|error| atomos_journal::said(error.as_ref()))
                .expect_err("no target kept")
        };
        assert!(why.contains("20250101T0000Z"), "{why}");
        needing(
            &directory.path().join("published").join(&hop.target),
            2 << 30,
            1,
        );
        let manifest = store
            .described(("office", "gw"), &hop, today)
            .expect("described");
        assert_eq!(
            (
                manifest.requirements.minimum.memory,
                manifest.requirements.recommended.cores
            ),
            (2 << 30, 2)
        );
    }

    #[test]
    fn a_store_says_what_it_cannot_make_list_or_keep_and_passes_over_what_is_no_version() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        // A directory that is another's is never taken for the store.
        let others = super::Store::at("/".into()).expect_err("root's");
        let said = atomos_journal::said(others.as_ref());
        assert!(said.starts_with("making / its owner's"), "{said}");
        let store = super::Store::at(at.join("published")).expect("made");
        // Passed over: a directory with no record, one whose record names
        // no release, and one whose record is of another version.
        for (name, written) in [
            ("20240101T0000Z.new", None),
            ("20240201T0000Z", Some(record("20240201T0000Z", None))),
            (
                "20240301T0000Z",
                Some(record("20240401T0000Z", Some("trixie"))),
            ),
            (
                "20240501T0000Z",
                Some(record("20240501T0000Z", Some("trixie"))),
            ),
        ] {
            let version = at.join("published").join(name);
            std::fs::create_dir(&version).expect("made");
            if let Some(written) = written {
                std::fs::write(version.join(super::RECORD), written).expect("written");
            }
        }
        assert_eq!(
            store.kept().expect("listed"),
            [super::Kept {
                version: "20240501T0000Z".to_owned(),
                release: "trixie".to_owned()
            }]
        );
        // A build to keep: its record must name its version and its release.
        let build = at.join("build");
        std::fs::create_dir(&build).expect("made");
        let uki = build.join("gw.efi");
        let refused = |why: &str| {
            let said = atomos_journal::said(store.keep(&uki).expect_err(why).as_ref());
            assert!(said.contains(why), "{said}");
        };
        refused("reading ");
        std::fs::write(uki.with_extension("manifest.json"), "{}").expect("written");
        refused("names no version");
        std::fs::write(
            uki.with_extension("manifest.json"),
            record("20240601T0000Z", None),
        )
        .expect("written");
        refused("names no Debian release");
        // Its files: one not there is said, and what was staged of it is
        // taken away the next time.
        std::fs::write(
            uki.with_extension("manifest.json"),
            record("20240601T0000Z", Some("trixie")),
        )
        .expect("written");
        refused("copying ");
        assert!(at.join("published/20240601T0000Z.new").is_dir());
        for ending in ["root.raw", "root-verity.raw", "efi"] {
            std::fs::write(uki.with_extension(ending), ending).expect("written");
        }
        // Where the version's own name is taken by something else, it is
        // not put in place over it.
        let taken = at.join("published/20240601T0000Z");
        std::fs::create_dir_all(taken.join("something")).expect("made");
        refused("putting ");
        std::fs::remove_dir_all(&taken).expect("taken away");
        // What was staged and cannot be taken away is said.
        let staged = at.join("published/20240601T0000Z.new");
        let locked = staged.join("locked");
        std::fs::create_dir_all(&locked).expect("made");
        std::fs::write(locked.join("held"), "").expect("written");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).expect("locked");
        refused("taking away ");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700))
            .expect("unlocked");
        let kept = store.keep(&uki).expect("kept");
        assert_eq!(kept.version, "20240601T0000Z");
        // One release: the first version its barrier, kept with the newest,
        // and what is between them goes -- said where it cannot.
        for version in ["20240501T0000Z", "20240601T0000Z", "20240701T0000Z"] {
            let kept_at = at.join("published").join(version);
            std::fs::create_dir_all(&kept_at).expect("made");
            std::fs::write(
                kept_at.join(super::RECORD),
                record(version, Some("bookworm")),
            )
            .expect("written");
        }
        let locked = at.join("published/20240601T0000Z/locked");
        std::fs::create_dir_all(&locked).expect("made");
        std::fs::write(locked.join("held"), "").expect("written");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).expect("locked");
        let held = store.pruned("20240701T0000Z").err();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700))
            .expect("unlocked");
        let said = atomos_journal::said(held.expect("held").as_ref());
        assert!(said.starts_with("taking away "), "{said}");
        store.pruned("20240701T0000Z").expect("pruned");
        assert!(!at.join("published/20240601T0000Z").exists());
        assert!(at.join("published/20240501T0000Z").exists());
        // A store whose directory is gone cannot be listed.
        std::fs::remove_dir_all(at.join("published")).expect("taken away");
        let unlisted = atomos_journal::said(store.kept().expect_err("gone").as_ref());
        assert!(unlisted.starts_with("listing "), "{unlisted}");
    }

    use super::{Hop, Kept, chain};

    fn kept(list: &[(&str, &str)]) -> Vec<Kept> {
        list.iter()
            .map(|(version, release)| Kept {
                version: (*version).to_owned(),
                release: (*release).to_owned(),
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
    const STORE: &[(&str, &str)] = &[
        ("20260101T0000Z", "trixie"),
        ("20260201T0000Z", "trixie"),
        ("20270101T0000Z", "forky"),
        ("20270201T0000Z", "forky"),
        ("20290101T0000Z", "duke"),
        ("20290201T0000Z", "duke"),
    ];

    #[test]
    fn a_version_of_the_generation_that_runs_or_the_next_is_one_push() {
        let kept = kept(STORE);
        // Within a generation: required, the barrier before -- none for
        // the first.
        assert_eq!(
            chain(&kept, "20260115T0000Z", "20260201T0000Z").expect("a chain"),
            [hop("20260201T0000Z", None, "20260201T0000Z")]
        );
        // The next generation, from anywhere in the one before.
        assert_eq!(
            chain(&kept, "20260115T0000Z", "20270201T0000Z").expect("a chain"),
            [hop(
                "20270201T0000Z",
                Some("20260101T0000Z"),
                "20270201T0000Z"
            )]
        );
        assert_eq!(
            chain(&kept, "20270115T0000Z", "20290201T0000Z").expect("a chain"),
            [hop(
                "20290201T0000Z",
                Some("20270101T0000Z"),
                "20290201T0000Z"
            )]
        );
    }

    #[test]
    fn a_machine_generations_behind_is_pushed_each_barrier_in_turn() {
        let kept = kept(STORE);
        assert_eq!(
            chain(&kept, "20260115T0000Z", "20290201T0000Z").expect("a chain"),
            [
                hop("20270101T0000Z", Some("20260101T0000Z"), "20290201T0000Z"),
                hop("20290201T0000Z", Some("20270101T0000Z"), "20290201T0000Z"),
            ]
        );
        // The barrier asked for itself: no hop twice.
        assert_eq!(
            chain(&kept, "20260115T0000Z", "20290101T0000Z").expect("a chain"),
            [
                hop("20270101T0000Z", Some("20260101T0000Z"), "20290101T0000Z"),
                hop("20290101T0000Z", Some("20270101T0000Z"), "20290101T0000Z"),
            ]
        );
        // A machine installed from a build older than every version kept:
        // the first generation's barrier first, which the next requires.
        assert_eq!(
            chain(&kept, "20250101T0000Z", "20270201T0000Z").expect("a chain"),
            [
                hop("20260101T0000Z", None, "20270201T0000Z"),
                hop("20270201T0000Z", Some("20260101T0000Z"), "20270201T0000Z"),
            ]
        );
        assert_eq!(
            chain(&kept, "20250101T0000Z", "20260201T0000Z").expect("a chain"),
            [hop("20260201T0000Z", None, "20260201T0000Z")]
        );
    }

    #[test]
    fn a_version_not_kept_or_not_newer_is_no_chain() {
        let kept = kept(STORE);
        let refused = chain(&kept, "20260115T0000Z", "20280101T0000Z").expect_err("not kept");
        let said = atomos_journal::said(refused.as_ref());
        assert!(said.contains("is no version kept"), "{said}");
        for running in ["20270201T0000Z", "20280101T0000Z"] {
            let refused = chain(&kept, running, "20270201T0000Z").expect_err("not newer");
            let said = atomos_journal::said(refused.as_ref());
            assert!(
                said.contains("which is not older than 20270201T0000Z"),
                "{said}"
            );
        }
    }

    #[test]
    fn barriers_are_the_first_of_each_release_and_kept_when_the_rest_goes() {
        assert_eq!(
            super::barriers(&kept(STORE)),
            kept(&[
                ("20260101T0000Z", "trixie"),
                ("20270101T0000Z", "forky"),
                ("20290101T0000Z", "duke"),
            ])
        );
        assert_eq!(super::barriers(&[]), Vec::new());
    }
}
