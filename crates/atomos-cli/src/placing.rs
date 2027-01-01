// SPDX-License-Identifier: Apache-2.0

//! Where a build's files go, and how they get there whole.
//!
//! One build writes the UKI, the system image and its verity partition
//! (decision 0061), and a record and a bill of materials beside them, all
//! named after one stem: `gw.efi`, `gw.root.raw`, `gw.root-verity.raw`,
//! `gw.manifest.json`, `gw.cdx.json` -- and, for a single virtual machine,
//! the settings it derived, `gw.derived.settings.yaml` (roadmap M11.8). The
//! files a build replaces are somebody's last working ones: truncating them
//! before the build has succeeded would leave nothing at all when it fails.
//! So each is written beside it, in the same directory, where nothing reads
//! it ([`Replacement`]), and all of them are put in place at the end, each
//! whole and on the disk, or gone if the build did not finish.

use std::path::{Path, PathBuf};

use atomos_config::schema::Config;
use atomos_error::{Context as _, Error};
use atomos_syscall_process::replacement::{Attributes, Existing, Replacement};

/// A file one build writes, named after its stem by the ending
/// [`File::ending`] says -- the one table of them, which the build names
/// its files by and a file is known as one of a build's by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum File {
    /// The UKI: `gw.efi`.
    Uki,
    /// The system image, for a slot: `gw.root.raw`.
    System,
    /// Its verity partition: `gw.root-verity.raw`.
    Verity,
    /// The boot loader that starts it from its slot: `gw.loader.efi`.
    Loader,
    /// The record of the build: `gw.manifest.json`.
    Record,
    /// Its bill of materials, CycloneDX's JSON: `gw.cdx.json`.
    Bill,
    /// The container images of atomos's own services it packed, one
    /// archive of their layout (roadmap M15.27): `gw.containers.tar`.
    Containers,
    /// The settings a single virtual machine's build derived:
    /// `gw.derived.settings.yaml`.
    Settings,
}

impl File {
    /// Every file a build writes beside its UKI.
    const BESIDE_THE_UKI: [Self; 7] = [
        Self::System,
        Self::Verity,
        Self::Loader,
        Self::Record,
        Self::Bill,
        Self::Containers,
        Self::Settings,
    ];

    /// What its name ends with, after the stem and a dot.
    const fn ending(self) -> &'static str {
        match self {
            Self::Uki => "efi",
            Self::System => "root.raw",
            Self::Verity => "root-verity.raw",
            Self::Loader => "loader.efi",
            Self::Record => "manifest.json",
            Self::Bill => "cdx.json",
            Self::Containers => "containers.tar",
            Self::Settings => "derived.settings.yaml",
        }
    }

    /// What it is of the build that wrote it, said after its name.
    pub(crate) const fn what(self) -> &'static str {
        match self {
            Self::Uki => "the image this build made",
            Self::System => "its root file system",
            Self::Verity => "the hashes its root file system is verified by",
            Self::Loader => "the boot loader that starts it from a disk",
            Self::Record => "the record of its build",
            Self::Bill => "its bill of materials",
            Self::Containers => "the container images its build packed",
            Self::Settings => "the settings its build derived for it",
        }
    }
}

/// The files of one build, named after one stem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Named {
    stem: PathBuf,
}

impl Named {
    /// From `--output`, or the configuration's name in this directory. The
    /// UKI's ending is taken off, so that `-o gw.efi` and `-o gw` name the
    /// same files.
    pub(crate) fn new(output: Option<&Path>, config: &Config) -> Self {
        let Some(output) = output else {
            return Self {
                stem: PathBuf::from(config.name.value.path_component()),
            };
        };
        let text = output.as_os_str().to_string_lossy();
        let stem = text
            .strip_suffix(File::Uki.ending())
            .and_then(|stem| stem.strip_suffix('.'))
            .map_or_else(|| output.to_path_buf(), PathBuf::from);
        Self { stem }
    }

    /// The UKI.
    pub(crate) fn uki(&self) -> PathBuf {
        self.file(File::Uki)
    }

    /// The system image, for a slot: named for the Discoverable Partitions
    /// Specification's root partition it goes into.
    pub(crate) fn system(&self) -> PathBuf {
        self.file(File::System)
    }

    /// Its verity partition: the hash tree and the parity.
    pub(crate) fn verity(&self) -> PathBuf {
        self.file(File::Verity)
    }

    /// The boot loader that starts it from its slot: systemd-boot, signed as
    /// the UKI is (decision 0061).
    pub(crate) fn loader(&self) -> PathBuf {
        self.file(File::Loader)
    }

    /// The record of the build.
    pub(crate) fn record(&self) -> PathBuf {
        self.file(File::Record)
    }

    /// Its bill of materials.
    pub(crate) fn sbom(&self) -> PathBuf {
        self.file(File::Bill)
    }

    /// The layout of the container images of atomos's own services the
    /// build packed (roadmap M15.27): one tar archive, as a container
    /// runtime imports it.
    pub(crate) fn containers(&self) -> PathBuf {
        self.file(File::Containers)
    }

    /// The bill of materials of the container image `name` the build
    /// packed (decision 0046): `<stem>.container-<name>.cdx.json`, the name
    /// one file's as the engine admits it, words of lowercase letters and
    /// digits ([`atomos_engine::containers::asked`]).
    pub(crate) fn container_bill(&self, name: &str) -> PathBuf {
        let mut image = self.stem.as_os_str().to_owned();
        image.push(format!(".container-{name}"));
        Self {
            stem: PathBuf::from(image),
        }
        .file(File::Bill)
    }

    /// The files of the build whose bill of materials is at `bill` -- the
    /// image's, or a container image's ([`Named::container_bill`]) --
    /// named after the stem before its ending: none where it has another
    /// ending, and no build's files are named after it.
    pub(crate) fn of_the_bill(bill: &Path) -> Option<Self> {
        let Self { stem } = Self::named_as(bill, File::Bill)?;
        let text = stem.to_str()?;
        let stem = (text.rsplit_once(".container-"))
            .filter(|(_, image)| !image.contains('/'))
            .map_or(text, |(stem, _)| stem);
        (!stem.is_empty()).then(|| Self {
            stem: PathBuf::from(stem),
        })
    }

    /// The build whose file other than its UKI `path` is named as, and
    /// which of its files: none for a name no build gives a file beside its
    /// UKI -- the UKI's own among them, and an installed disk's.
    pub(crate) fn beside_its_uki(path: &Path) -> Option<(Self, File)> {
        File::BESIDE_THE_UKI
            .into_iter()
            .find_map(|file| Self::named_as(path, file).map(|named| (named, file)))
    }

    /// The files of the build that names `path` as its `file`, after the
    /// stem before that file's ending: none where it has another ending, or
    /// nothing before it.
    fn named_as(path: &Path, file: File) -> Option<Self> {
        let text = path.to_str()?;
        let stem = text.strip_suffix(file.ending())?.strip_suffix('.')?;
        (!stem.is_empty()).then(|| Self {
            stem: PathBuf::from(stem),
        })
    }

    /// The settings a single virtual machine's build derived and bound it
    /// by (roadmap M11.8): a settings file, which `--settings` reads, under
    /// an ending no settings file a person writes for a machine takes --
    /// `<machine>.settings.yaml` -- so that the build replaces no such file
    /// and takes its own away where it derives none.
    pub(crate) fn settings(&self) -> PathBuf {
        self.file(File::Settings)
    }

    /// Its `file`: the stem, a dot and the file's ending.
    fn file(&self, file: File) -> PathBuf {
        let mut name = self.stem.as_os_str().to_owned();
        name.push(".");
        name.push(file.ending());
        PathBuf::from(name)
    }

    /// Refuse, before anything is built, a name that names no file -- `dist/`,
    /// `.` -- and a name where a directory is: what goes there is a file.
    pub(crate) fn can_go(&self, config: &Config) -> Result<(), Error> {
        // The endings would make `dist/.efi`, `..efi`: files nobody sees,
        // under a name nobody chose.
        let text = self.stem.to_string_lossy();
        // `-o .efi` is an ending and nothing before it.
        if text.is_empty() {
            return Err(Error::message(format!(
                "the output is an ending and no name: `--output {}` names the files after the \
                 configuration, in this directory",
                config.name.value
            )));
        }
        let last = text.rsplit('/').next().unwrap_or_default();
        if matches!(last, "" | "." | "..") {
            return Err(Error::message(format!(
                "{text} names a directory and not the files: `--output {}/{}` puts them in it, \
                 named after the configuration",
                text.trim_end_matches('/'),
                config.name.value
            )));
        }
        // `.container-` is where the files of the build's container images
        // begin, `<stem>.container-<image>.cdx.json`: a stem holding it would
        // name its own bill as another build's image's.
        if last.contains(".container-") {
            return Err(atomos_error::Error::message(format!(
                "{text} names the files of a container image of another build's: `--output {}` \
                 names these",
                text.replace(".container-", "-container-")
            )));
        }
        // The directory the files go in is there before step 1, not found
        // missing after the build's last step (QA, 2026-12-13).
        let directory = self
            .stem
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        match std::fs::metadata(directory) {
            Ok(found) if found.is_dir() => {}
            Ok(_) => {
                return Err(Error::message(format!(
                    "{} is not a directory, and the files of `--output {text}` go in it",
                    directory.display()
                )));
            }
            Err(error) => {
                return Err(Error::message(format!(
                    "the directory {} the files of `--output {text}` go in is not there ({}): \
                 make it first",
                    directory.display(),
                    atomos_error::said(&error)
                )));
            }
        }
        for target in [
            self.uki(),
            self.system(),
            self.verity(),
            self.loader(),
            self.record(),
            self.sbom(),
            self.settings(),
        ] {
            if std::fs::symlink_metadata(&target).is_ok_and(|found| found.is_dir()) {
                return Err(Error::message(format!(
                    "{} is a directory, and what goes there is a file: name the files with \
                     `--output`, inside the directory if that is where they belong",
                    target.display()
                )));
            }
        }
        Ok(())
    }
}

/// Files written beside where they go, and put there together once the build
/// is whole: what is not put there goes when this is dropped -- a build that
/// did not finish leaves nothing half-written behind.
#[derive(Debug, Default)]
pub(crate) struct Placing {
    /// Each file as it is being written, and where it goes.
    pending: Vec<(Replacement, PathBuf)>,
    /// Each file of an earlier build this one does not write, taken away
    /// once its own are in place.
    taken_away: Vec<PathBuf>,
}

impl Placing {
    /// A new file that will go to `target`, readable by all as every file a
    /// build writes. Where the file system has no unnamed file, it is
    /// written under a name of its own beginning [`staging`]'s, and what a
    /// build of the same file that did not finish left so -- hundreds of
    /// megabytes, perhaps -- is removed first.
    pub(crate) fn begin(&mut self, target: &Path) -> Result<std::fs::File, Error> {
        let writing = || format!("cannot write {}", target.display());
        let prefix = staging(target);
        if let Ok(entries) =
            std::fs::read_dir(atomos_syscall_process::replacement::directory_of(target))
        {
            for entry in entries.flatten() {
                if left_by(&prefix, entry.file_name().as_encoded_bytes()) {
                    let left = entry.path();
                    std::fs::remove_file(&left).with_context(|| {
                        format!(
                            "cannot remove {}, which a build that did not finish left",
                            left.display()
                        )
                    })?;
                }
            }
        }
        let replacement = Replacement::beside_with_prefix(
            target,
            Attributes::mode(0o644),
            Existing::Replaced,
            &prefix,
        )
        .with_context(writing)?;
        let file = replacement.file().try_clone().with_context(writing)?;
        self.pending.push((replacement, target.to_path_buf()));
        Ok(file)
    }

    /// A file that will go to `target`, written whole now.
    pub(crate) fn write(&mut self, target: &Path, contents: &[u8]) -> Result<(), Error> {
        use std::io::Write as _;
        let mut file = self.begin(target)?;
        file.write_all(contents)
            .with_context(|| format!("cannot write {}", target.display()))
    }

    /// `target`, a file an earlier build wrote and this one does not, taken
    /// away once this build's files are in place: what stays beside an image
    /// is of that image.
    pub(crate) fn take_away(&mut self, target: &Path) {
        self.taken_away.push(target.to_path_buf());
    }

    /// Put every file in place, in the order they were begun: each on the
    /// disk before it has its name, so that a crash after a rename cannot leave
    /// a file of the right name and no content where the last working one was
    /// ([`Replacement::commit`]). Where one cannot be, those not yet in place
    /// go -- hundreds of megabytes nobody asked for, beside files that were
    /// not replaced. Then each file [`Placing::take_away`] names, where it is
    /// there.
    pub(crate) fn place(self) -> Result<(), Error> {
        for (replacement, target) in self.pending {
            replacement
                .commit()
                .with_context(|| format!("putting {} in place", target.display()))?;
        }
        for target in self.taken_away {
            match std::fs::remove_file(&target) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    return Err(error)
                        .with_context(|| format!("cannot take {} away", target.display()));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// Whether `name` is one a replacement under `prefix` gives its file:
/// the prefix, then the 16 hexadecimal digits of its 64 random bits.
fn left_by(prefix: &str, name: &[u8]) -> bool {
    name.strip_prefix(prefix.as_bytes()).is_some_and(|digits| {
        digits.len() == 16
            && digits
                .iter()
                .all(|digit| digit.is_ascii_digit() || (b'a'..=b'f').contains(digit))
    })
}

/// How the name `target` is written under begins where the file system
/// has no unnamed file: hidden, and its own name's, so that only a build of
/// the same file takes away what one before left.
fn staging(target: &Path) -> String {
    format!(
        ".{}.partial-",
        target.file_name().unwrap_or_default().to_string_lossy()
    )
}

/// The files of a build being opened as the engine asks for them.
pub(crate) struct Opening<'a> {
    pub(crate) named: &'a Named,
    pub(crate) placing: &'a mut Placing,
}

impl atomos_engine::outputs::Outputs for Opening<'_> {
    fn open(&mut self) -> Result<Box<dyn std::io::Write + Send>, std::io::Error> {
        let file = self
            .placing
            .begin(&self.named.uki())
            .map_err(std::io::Error::other)?;
        Ok(Box::new(file))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Named, Opening, Placing};

    fn config(source: &str) -> atomos_config::schema::Config {
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", source).expect("a configuration")
    }

    #[test]
    fn a_bill_names_the_record_of_its_build_beside_it() {
        // Requirement: a bill is read as atomos's only where the record of
        // the build beside it names it (decision 0281, R2; roadmap M4.105):
        // the record is the one of the same stem. Technique: partitions --
        // a bill of the build's ending in a directory and alone, another
        // ending, the ending alone. Oracle: the endings `sbom` and `record`
        // write.
        let several = config("target: vm\n");
        let built = Named::new(Some(Path::new("out/gw.efi")), &several);
        assert_eq!(Named::of_the_bill(&built.sbom()), Some(built.clone()));
        assert_eq!(
            Named::of_the_bill(Path::new("gw.cdx.json")).map(|named| named.record()),
            Some(Path::new("gw.manifest.json").to_path_buf())
        );
        assert_eq!(Named::of_the_bill(Path::new("gw.spdx.json")), None);
        assert_eq!(Named::of_the_bill(Path::new(".cdx.json")), None);
        assert_eq!(Named::of_the_bill(Path::new("gwcdx.json")), None);
        // A container image's bill is of the build beside which it lies
        // (roadmap M15.27).
        let image = built.container_bill("identity-server");
        assert_eq!(Named::of_the_bill(&image), Some(built.clone()));
        assert_eq!(
            Named::of_the_bill(Path::new("out.container-a/gw.cdx.json")),
            Some(Named::new(
                Some(Path::new("out.container-a/gw.efi")),
                &several
            ))
        );
    }

    /// Verifies: REQ-CLI-296. Technique: decision-table. Oracle: relation.
    ///
    /// A file a build writes beside its UKI is known as that file of that
    /// build by the one table the build names its files by
    /// (realuse-r17-4): every file of a build, and names that are none --
    /// the UKI, an installed disk, a configuration, an ending alone, an
    /// ending without its dot. The relation: each name `Named::new` gives
    /// the build of `out/laptop.efi` is read back as that build's file.
    #[test]
    fn a_file_beside_a_uki_is_known_by_the_name_the_build_gives_it() {
        let several = config("target: vm\n");
        let built = Named::new(Some(Path::new("out/laptop.efi")), &several);
        for (path, file) in [
            (built.system(), super::File::System),
            (built.verity(), super::File::Verity),
            (built.loader(), super::File::Loader),
            (built.record(), super::File::Record),
            (built.sbom(), super::File::Bill),
            (built.containers(), super::File::Containers),
            (built.settings(), super::File::Settings),
        ] {
            assert_eq!(
                Named::beside_its_uki(&path),
                Some((built.clone(), file)),
                "{}",
                path.display()
            );
        }
        for none in [
            built.uki(),
            Path::new("out/laptop.img").to_path_buf(),
            Path::new("laptop.atomos.yaml").to_path_buf(),
            Path::new(".root.raw").to_path_buf(),
            Path::new("laptoproot.raw").to_path_buf(),
        ] {
            assert_eq!(Named::beside_its_uki(&none), None, "{}", none.display());
        }
    }

    #[test]
    fn the_files_of_a_build_are_named_after_one_stem() {
        let several = config("target: vm\n");
        let named = Named::new(Some(Path::new("out/gw.efi")), &several);
        assert_eq!(named.uki(), Path::new("out/gw.efi"));
        assert_eq!(named.loader(), Path::new("out/gw.loader.efi"));
        assert_eq!(named.record(), Path::new("out/gw.manifest.json"));
        assert_eq!(named.system(), Path::new("out/gw.root.raw"));
        assert_eq!(named.verity(), Path::new("out/gw.root-verity.raw"));
        assert_eq!(named.sbom(), Path::new("out/gw.cdx.json"));
        assert_eq!(named.settings(), Path::new("out/gw.derived.settings.yaml"));
        assert_eq!(Named::new(Some(Path::new("out/gw")), &several), named);
        // An ending that is not the UKI's is part of the name: a disk's is
        // no file a build writes (decision 0141).
        assert_eq!(
            Named::new(Some(Path::new("gw.qcow2")), &several).record(),
            Path::new("gw.qcow2.manifest.json")
        );
        assert_eq!(
            Named::new(None, &several).record(),
            Path::new("gw.manifest.json")
        );
    }

    #[test]
    fn a_directory_where_a_file_goes_is_refused_before_anything_is_built() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-placing-dir-")
            .tempdir()
            .expect("a directory of the test's own");
        let directory = temporary.path();
        std::fs::create_dir_all(directory.join("gw.loader.efi")).expect("made");
        let several = config("target: vm\n");
        let said = Named::new(Some(&directory.join("gw")), &several)
            .can_go(&several)
            .map_err(|error| atomos_error::said(error.as_ref()));
        let other = Named::new(Some(&directory.join("other")), &several).can_go(&several);
        assert!(said.expect_err("refused").contains("is a directory"));
        assert!(other.is_ok());
    }

    #[test]
    fn a_file_an_earlier_build_wrote_and_this_one_does_not_is_taken_away_once_its_own_are_placed() {
        // Requirement: what stays beside an image is of that image -- the
        // settings an earlier build of a virtual machine derived, where this
        // one derives none (roadmap M11.8). Technique: partition -- a file
        // there, none there, a directory there. Oracle: the files there
        // after, and what is said.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-placing-away-")
            .tempdir()
            .expect("a directory of the test's own");
        let directory = temporary.path();
        let earlier = directory.join("gw.derived.settings.yaml");
        std::fs::write(&earlier, "hostname: gw\n").expect("written");
        let mut placing = Placing::default();
        placing
            .write(&directory.join("gw.manifest.json"), b"{}")
            .expect("written");
        placing.take_away(&earlier);
        placing.take_away(&directory.join("never.derived.settings.yaml"));
        placing.place().expect("placed");
        assert!(directory.join("gw.manifest.json").is_file());
        assert!(!earlier.exists(), "taken away");
        // A directory there is no file a build wrote: said, and kept.
        let kept = directory.join("kept.derived.settings.yaml");
        std::fs::create_dir_all(kept.join("inside")).expect("made");
        let mut placing = Placing::default();
        placing.take_away(&kept);
        let why = placing
            .place()
            .map_err(|error| atomos_error::said(error.as_ref()))
            .expect_err("refused");
        assert!(
            why.starts_with(&format!("cannot take {} away", kept.display())),
            "{why}"
        );
        assert!(kept.is_dir());
    }

    #[test]
    fn a_name_that_names_no_file_is_refused_with_the_one_that_would() {
        let one = config("");
        for (output, instead) in [
            ("dist/", "--output dist/gw"),
            ("dist//", "--output dist/gw"),
            (".", "--output ./gw"),
            ("..", "--output ../gw"),
            ("out/.", "--output out/./gw"),
            ("/", "--output /gw"),
            (".efi", "--output gw"),
            ("out/web.container-1.efi", "--output out/web-container-1"),
        ] {
            let why = Named::new(Some(Path::new(output)), &one)
                .can_go(&one)
                .map_err(|error| atomos_error::said(error.as_ref()))
                .expect_err("refused");
            assert!(why.contains(instead), "for {output}: {why}");
        }
        // A name that starts with a dot is a name somebody chose.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-placing-dot-")
            .tempdir()
            .expect("a directory of the test's own");
        assert!(
            Named::new(Some(&temporary.path().join(".gw")), &one)
                .can_go(&one)
                .is_ok()
        );
    }

    #[test]
    fn a_directory_that_is_not_there_is_refused_before_anything_is_built() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-placing-parent-")
            .tempdir()
            .expect("a directory of the test's own");
        let directory = temporary.path();
        let one = config("");
        let missing = directory.join("out");
        let why = Named::new(Some(&missing.join("ci")), &one)
            .can_go(&one)
            .map_err(|error| atomos_error::said(error.as_ref()))
            .expect_err("refused");
        assert!(
            why.contains(&format!("the directory {} ", missing.display()))
                && why.ends_with("make it first"),
            "{why}"
        );
        // A file where the directory should be is said as that.
        std::fs::write(&missing, b"a file").expect("written");
        let why = Named::new(Some(&missing.join("ci")), &one)
            .can_go(&one)
            .map_err(|error| atomos_error::said(error.as_ref()))
            .expect_err("refused");
        assert!(
            why.starts_with(&format!("{} is not a directory", missing.display())),
            "{why}"
        );
        // A bare name goes in this directory, which is always there.
        assert!(Named::new(Some(Path::new("gw")), &one).can_go(&one).is_ok());
    }

    #[test]
    fn nothing_is_in_place_until_everything_is_and_nothing_is_left_when_it_fails() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-placing-")
            .tempdir()
            .expect("a directory of the test's own");
        let directory = temporary.path();
        let image = directory.join("gw.efi");
        std::fs::write(&image, b"the last image that worked").expect("written");

        // A build that stops: the last image stays, nothing half-written does.
        {
            let mut placing = Placing::default();
            placing
                .write(&image, b"half of a new one")
                .expect("written");
            placing
                .write(&directory.join("gw.manifest.json"), b"{}")
                .expect("written");
        }
        assert_eq!(
            std::fs::read(&image).expect("there"),
            b"the last image that worked"
        );
        assert_eq!(
            std::fs::read_dir(directory).expect("listed").count(),
            1,
            "nothing but the last image"
        );

        // One that finishes: everything in place, nothing partial.
        let mut placing = Placing::default();
        placing.write(&image, b"a new one").expect("written");
        placing
            .write(&directory.join("gw.manifest.json"), b"{}")
            .expect("written");
        placing.place().expect("placed");
        assert_eq!(std::fs::read(&image).expect("there"), b"a new one");
        assert_eq!(std::fs::read_dir(directory).expect("listed").count(), 2);

        // And one whose file cannot be put where it goes: a directory made
        // there meanwhile. What could not be placed is removed.
        let mut placing = Placing::default();
        placing
            .write(&directory.join("blocked"), b"x")
            .expect("written");
        std::fs::create_dir_all(directory.join("blocked/inside")).expect("made meanwhile");
        assert!(placing.place().is_err());
        assert_eq!(
            std::fs::read_dir(directory).expect("listed").count(),
            3,
            "nothing but the two placed and the directory in the way"
        );

        // A link where the file goes is replaced, not written through.
        let elsewhere = directory.join("elsewhere");
        std::fs::write(&elsewhere, b"somebody's").expect("written");
        std::fs::remove_file(&image).expect("removed");
        std::os::unix::fs::symlink(&elsewhere, &image).expect("a link");
        let mut placing = Placing::default();
        placing.write(&image, b"newer").expect("written");
        placing.place().expect("placed");
        assert_eq!(std::fs::read(&elsewhere).expect("there"), b"somebody's");
    }

    #[test]
    fn the_uki_a_build_opens_is_placed_with_the_rest_under_its_name() {
        use std::io::Write as _;

        use atomos_engine::outputs::Outputs as _;

        let temporary = tempfile::Builder::new()
            .prefix("atomos-opening-")
            .tempdir()
            .expect("a directory of the test's own");
        let directory = temporary.path();
        let gateway = config("");
        let named = Named::new(Some(&directory.join("gw")), &gateway);
        let mut placing = Placing::default();
        {
            let mut opening = Opening {
                named: &named,
                placing: &mut placing,
            };
            let mut image = opening.open().expect("opened");
            image.write_all(b"an image").expect("written");
        }
        assert!(!directory.join("gw.efi").exists(), "not before the rest");
        placing.place().expect("placed");
        assert_eq!(
            std::fs::read(directory.join("gw.efi")).expect("there"),
            b"an image"
        );
    }

    /// Verifies: REQ-FILE-4 for a build's files. Technique: state
    /// transition -- a build killed on a file system without unnamed files
    /// left its file under a name of its own; the next build of that file
    /// begins. Oracle: specification -- what it left is gone, another
    /// file's and a name of another form stay; one that cannot be taken
    /// away is said.
    #[test]
    fn what_a_killed_build_left_of_a_file_goes_when_the_next_begins_it() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-leftover-")
            .tempdir()
            .expect("a directory of the test's own");
        let directory = temporary.path();
        let image = directory.join("gw.efi");
        let left = directory.join(format!("{}0123456789abcdef", super::staging(&image)));
        let others = [
            directory.join(format!(
                "{}0123456789abcdef",
                super::staging(&directory.join("gw.root.raw"))
            )),
            directory.join("gw.efi.partial"),
            // Another target's, whose name begins as this one's prefix,
            // and digits no replacement writes.
            directory.join(format!("{}0123456789abcdef-x", super::staging(&image))),
            directory.join(format!("{}0123456789ABCDEF", super::staging(&image))),
        ];
        for path in others.iter().chain([&left]) {
            std::fs::write(path, b"half").expect("written");
        }
        let mut placing = Placing::default();
        placing.write(&image, b"an image").expect("written");
        assert!(!left.exists());
        for other in &others {
            assert!(other.exists(), "{}", other.display());
        }
        placing.place().expect("placed");
        assert_eq!(std::fs::read(&image).expect("there"), b"an image");
        std::fs::create_dir_all(left.join("inside")).expect("a directory in its place");
        let said = format!(
            "{:#}",
            Placing::default().write(&image, b"x").expect_err("refused")
        );
        assert!(
            said.starts_with(&format!("cannot remove {}", left.display())),
            "{said}"
        );
    }

    #[test]
    fn a_file_that_cannot_be_begun_says_why() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-unbegun-")
            .tempdir()
            .expect("a directory of the test's own");
        let directory = temporary.path();
        let mut placing = Placing::default();
        // In a directory that is not there.
        let nowhere = directory.join("nowhere/gw.efi");
        let said = format!("{:#}", placing.write(&nowhere, b"x").expect_err("refused"));
        assert!(
            said.starts_with(&format!("cannot write {}", nowhere.display())),
            "{said}"
        );
    }
}
