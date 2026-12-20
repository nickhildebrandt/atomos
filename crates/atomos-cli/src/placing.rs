// SPDX-License-Identifier: Apache-2.0

//! Where a build's files go, and how they get there whole.
//!
//! One build writes a file per format the configuration names (Q-085), the
//! system image and its verity partition (decision 0061), and a record and a
//! bill of materials beside them, all named after one stem: `gw.efi`,
//! `gw.qcow2`, `gw.root.raw`, `gw.root-verity.raw`, `gw.manifest.json`,
//! `gw.cdx.json`. The files a build
//! replaces are somebody's last working ones: truncating them before the build
//! has succeeded would leave nothing at all when it fails. So each is written
//! as `<file>.partial` in the same directory -- the same filesystem, so the
//! rename is atomic -- and all of them are put in place at the end, or removed
//! if the build did not finish.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use atomos_config::schema::{Artefact, Config};
use atomos_image::sparse::Sink;

/// What the name of the manifest that proves a build's version ends with,
/// beside its UKI: `gw.update-manifest`, as `gw.efi` is the UKI's.
pub(crate) const PROOF: &str = "update-manifest";

/// The files of one build, named after one stem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Named {
    stem: PathBuf,
}

impl Named {
    /// From `--output`, or the configuration's name in this directory. An
    /// ending of one of the formats is taken off, so that `-o gw.efi` and
    /// `-o gw` name the same files.
    pub(crate) fn new(output: Option<&Path>, config: &Config) -> Self {
        let Some(output) = output else {
            return Self {
                stem: PathBuf::from(&config.name.value),
            };
        };
        let text = output.as_os_str().to_string_lossy();
        let stem = config
            .artefacts()
            .iter()
            .find_map(|artefact| text.strip_suffix(&format!(".{}", artefact.extension())))
            .map_or_else(|| output.to_path_buf(), PathBuf::from);
        Self { stem }
    }

    /// The file of one format.
    pub(crate) fn file(&self, artefact: Artefact) -> PathBuf {
        self.ending(artefact.extension())
    }

    /// The system image, for a slot: named for the Discoverable Partitions
    /// Specification's root partition it goes into.
    pub(crate) fn system(&self) -> PathBuf {
        self.ending("root.raw")
    }

    /// Its verity partition: the hash tree and the parity.
    pub(crate) fn verity(&self) -> PathBuf {
        self.ending("root-verity.raw")
    }

    /// The boot loader that starts it from its slot: systemd-boot, signed as
    /// the UKI is (decision 0061).
    pub(crate) fn loader(&self) -> PathBuf {
        self.ending("loader.efi")
    }

    /// The manifest an administrator signed for the version, for a machine
    /// that takes updates: what an installation copies beside the UKI onto
    /// every disk (decision 0078).
    pub(crate) fn proof(&self) -> PathBuf {
        self.ending(PROOF)
    }

    /// The record of the build.
    pub(crate) fn record(&self) -> PathBuf {
        self.ending("manifest.json")
    }

    /// Its bill of materials.
    pub(crate) fn sbom(&self) -> PathBuf {
        self.ending("cdx.json")
    }

    fn ending(&self, ending: &str) -> PathBuf {
        let mut name = self.stem.as_os_str().to_owned();
        name.push(".");
        name.push(ending);
        PathBuf::from(name)
    }

    /// Refuse, before anything is built, a name that names no file -- `dist/`,
    /// `.` -- and a name where a directory is: what goes there is a file.
    pub(crate) fn can_go(&self, config: &Config) -> Result<()> {
        // The endings would make `dist/.efi`, `..efi`: files nobody sees,
        // under a name nobody chose.
        let text = self.stem.to_string_lossy();
        // `-o .efi` is an ending and nothing before it.
        if text.is_empty() {
            anyhow::bail!(
                "the output is an ending and no name: `--output {}` names the files after the \
                 configuration, in this directory",
                config.name.value
            );
        }
        let last = text.rsplit('/').next().unwrap_or_default();
        if matches!(last, "" | "." | "..") {
            anyhow::bail!(
                "{text} names a directory and not the files: `--output {}/{}` puts them in it, \
                 named after the configuration",
                text.trim_end_matches('/'),
                config.name.value
            );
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
            Ok(_) => anyhow::bail!(
                "{} is not a directory, and the files of `--output {text}` go in it",
                directory.display()
            ),
            Err(error) => anyhow::bail!(
                "the directory {} the files of `--output {text}` go in is not there ({}): \
                 make it first",
                directory.display(),
                atomos_journal::said(&error)
            ),
        }
        for target in config
            .artefacts()
            .into_iter()
            .map(|artefact| self.file(artefact))
            .chain([
                self.system(),
                self.verity(),
                self.proof(),
                self.record(),
                self.sbom(),
            ])
        {
            if std::fs::symlink_metadata(&target).is_ok_and(|found| found.is_dir()) {
                anyhow::bail!(
                    "{} is a directory, and what goes there is a file: name the files with \
                     `--output`, inside the directory if that is where they belong",
                    target.display()
                );
            }
        }
        Ok(())
    }
}

/// Files written beside where they go, and put there together once the build
/// is whole.
#[derive(Debug, Default)]
pub(crate) struct Placing {
    /// Each file as it is being written, and where it goes.
    pending: Vec<(PathBuf, PathBuf)>,
    /// What an earlier build put where this one puts nothing, taken away
    /// once this one's files are in place.
    gone: Vec<PathBuf>,
}

impl Placing {
    /// A new file that will go to `target`.
    pub(crate) fn begin(&mut self, target: &Path) -> Result<std::fs::File> {
        let partial = partial(target);
        let file = made_new(&partial)?;
        self.pending.push((partial, target.to_path_buf()));
        Ok(file)
    }

    /// A file that will go to `target`, written whole now.
    pub(crate) fn write(&mut self, target: &Path, contents: &[u8]) -> Result<()> {
        use std::io::Write as _;
        let mut file = self.begin(target)?;
        file.write_all(contents)
            .with_context(|| format!("cannot write {}", partial(target).display()))
    }

    /// A file an earlier build may have left at `target`, which this one
    /// writes nothing to: taken away once everything this one writes is in
    /// place, and left where it does not finish.
    pub(crate) fn absent(&mut self, target: PathBuf) {
        self.gone.push(target);
    }

    /// Put every file in place, in the order they were begun: each on the
    /// disk before it has its name, so that a crash after a rename cannot leave
    /// a file of the right name and no content where the last working one was.
    /// Then what is to be absent is taken away.
    pub(crate) fn place(mut self) -> Result<()> {
        let pending = std::mem::take(&mut self.pending);
        for (index, (partial, target)) in pending.iter().enumerate() {
            let placed = std::fs::File::open(partial)
                .and_then(|file| file.sync_all())
                .and_then(|()| std::fs::rename(partial, target));
            if let Err(error) = placed {
                // Hundreds of megabytes nobody asked for, beside files that
                // were not replaced.
                for (partial, _) in &pending[index..] {
                    let _ = std::fs::remove_file(partial);
                }
                return Err(error)
                    .with_context(|| format!("putting {} in place", target.display()));
            }
        }
        for gone in std::mem::take(&mut self.gone) {
            if let Err(error) = std::fs::remove_file(&gone)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                return Err(error).with_context(|| {
                    format!(
                        "taking away {}, which an earlier build left and this one does not write",
                        gone.display()
                    )
                });
            }
        }
        Ok(())
    }
}

impl Drop for Placing {
    /// A build that did not finish leaves nothing half-written behind.
    fn drop(&mut self) {
        for (partial, _) in &self.pending {
            let _ = std::fs::remove_file(partial);
        }
    }
}

/// The files of a build being opened as the engine asks for them.
pub(crate) struct Opening<'a> {
    pub(crate) named: &'a Named,
    pub(crate) placing: &'a mut Placing,
}

impl atomos_engine::outputs::Outputs for Opening<'_> {
    fn open(&mut self, artefact: Artefact) -> std::io::Result<Box<dyn Sink + Send>> {
        let file = self
            .placing
            .begin(&self.named.file(artefact))
            .map_err(std::io::Error::other)?;
        Ok(Box::new(file))
    }
}

/// Where a file is written before it has its name.
fn partial(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".partial");
    path.with_file_name(name)
}

/// A file made new at `path`.
///
/// Whatever has that name is the leftover of a build that did not finish --
/// or a link put there to have this written through it, which is why the name
/// is cleared and then made new rather than opened.
fn made_new(path: &Path) -> Result<std::fs::File> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("cannot remove {}", path.display()));
        }
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("cannot write {}", path.display()))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Named, Opening, Placing};

    fn config(source: &str) -> atomos_config::schema::Config {
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", source).expect("a configuration")
    }

    #[test]
    fn the_files_of_a_build_are_named_after_one_stem() {
        let several = config("target: vm\noutputs: [uki, raw]\n");
        let named = Named::new(Some(Path::new("out/gw.efi")), &several);
        assert_eq!(
            named.file(atomos_config::schema::Artefact::Uki),
            Path::new("out/gw.efi")
        );
        assert_eq!(
            named.file(atomos_config::schema::Artefact::Raw),
            Path::new("out/gw.img")
        );
        assert_eq!(named.record(), Path::new("out/gw.manifest.json"));
        assert_eq!(named.system(), Path::new("out/gw.root.raw"));
        assert_eq!(named.verity(), Path::new("out/gw.root-verity.raw"));
        assert_eq!(named.sbom(), Path::new("out/gw.cdx.json"));
        assert_eq!(Named::new(Some(Path::new("out/gw")), &several), named);
        // An ending that is not one of this build's formats is part of the
        // name.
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
        std::fs::create_dir_all(directory.join("gw.img")).expect("made");
        let several = config("target: vm\noutputs: [uki, raw]\n");
        let said = Named::new(Some(&directory.join("gw")), &several)
            .can_go(&several)
            .map_err(|error| atomos_journal::said(error.as_ref()));
        let other = Named::new(Some(&directory.join("other")), &several).can_go(&several);
        assert!(said.expect_err("refused").contains("is a directory"));
        assert!(other.is_ok());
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
        ] {
            let why = Named::new(Some(Path::new(output)), &one)
                .can_go(&one)
                .map_err(|error| atomos_journal::said(error.as_ref()))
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
            .map_err(|error| atomos_journal::said(error.as_ref()))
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
            .map_err(|error| atomos_journal::said(error.as_ref()))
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
        assert!(!directory.join("blocked.partial").exists());

        // A link where the file goes is replaced, not written through.
        let elsewhere = directory.join("elsewhere");
        std::fs::write(&elsewhere, b"somebody's").expect("written");
        std::os::unix::fs::symlink(&elsewhere, directory.join("gw.efi.partial")).expect("a link");
        let mut placing = Placing::default();
        placing.write(&image, b"newer").expect("written");
        placing.place().expect("placed");
        assert_eq!(std::fs::read(&elsewhere).expect("there"), b"somebody's");

        // What an earlier build left where this one writes nothing: there
        // while the build does not finish, gone once it does -- there or
        // not -- and said where it cannot be taken away.
        let stale = directory.join("gw.update-manifest");
        std::fs::write(&stale, b"an earlier build's").expect("written");
        {
            let mut placing = Placing::default();
            placing.write(&image, b"unfinished").expect("written");
            placing.absent(stale.clone());
        }
        assert_eq!(std::fs::read(&stale).expect("there"), b"an earlier build's");
        for _ in 0..2 {
            let mut placing = Placing::default();
            placing.write(&image, b"newest").expect("written");
            placing.absent(stale.clone());
            placing.place().expect("placed");
            assert!(!stale.exists());
        }
        std::fs::create_dir_all(stale.join("inside")).expect("a directory in its place");
        let mut placing = Placing::default();
        placing.absent(stale.clone());
        let why = placing
            .place()
            .map_err(|error| atomos_journal::said(error.as_ref()))
            .expect_err("refused");
        assert!(
            why.starts_with(&format!(
                "taking away {}, which an earlier build left and this one does not write: ",
                stale.display()
            )),
            "{why}"
        );
    }

    #[test]
    fn what_a_build_opens_by_its_format_is_placed_with_the_rest_under_its_name() {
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
            let mut image = opening
                .open(atomos_config::schema::Artefact::Uki)
                .expect("opened");
            image.write_all(b"an image").expect("written");
            image.set_len(16).expect("as long as it is");
        }
        assert!(!directory.join("gw.efi").exists(), "not before the rest");
        placing.place().expect("placed");
        assert_eq!(
            std::fs::read(directory.join("gw.efi")).expect("there"),
            b"an image\0\0\0\0\0\0\0\0"
        );
    }

    #[test]
    fn a_file_that_cannot_be_begun_says_why() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-unbegun-")
            .tempdir()
            .expect("a directory of the test's own");
        let directory = temporary.path();
        std::fs::create_dir_all(directory.join("gw.efi.partial")).expect("made");
        let mut placing = Placing::default();
        // Where its partial file goes, a directory nobody should have made.
        let said = format!(
            "{:#}",
            placing
                .begin(&directory.join("gw.efi"))
                .expect_err("refused")
        );
        assert!(
            said.starts_with(&format!(
                "cannot remove {}",
                directory.join("gw.efi.partial").display()
            )),
            "{said}"
        );
        // And in a directory that is not there.
        let nowhere = directory.join("nowhere/gw.efi");
        let said = format!("{:#}", placing.write(&nowhere, b"x").expect_err("refused"));
        assert!(
            said.starts_with(&format!(
                "cannot write {}",
                directory.join("nowhere/gw.efi.partial").display()
            )),
            "{said}"
        );
    }
}
