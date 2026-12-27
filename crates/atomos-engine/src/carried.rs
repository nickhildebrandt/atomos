// SPDX-License-Identifier: Apache-2.0

//! One build in every image ([decision 0318]), as a build knows it: what
//! an image's record ([`crate::manifest`]) says it carries, read into an
//! [`atomos_concordance::Carried`] -- the record being this crate's format,
//! the kinds of what atomos laid spelled in it as the leaf's
//! [`atomos_concordance::Kind`] -- the key of the project whose db
//! certificate signs it, and an image
//! entered into its run's directory before it is joined to the run's other
//! images. The concordance itself, and what judges images together, is the
//! leaf `atomos-concordance`, which the CI's driver judges a stage's parts
//! by without linking the product ([decision 0200]).
//!
//! [decision 0318]: ../../../docs/decisions/0318-one-build-for-every-image.md
//! [decision 0200]: ../../../docs/decisions/0200-the-ci-in-rust.md

use std::io::Write as _;
use std::path::Path;

use atomos_concordance::{
    Build, Carried, Concordance, ENTERED, Identity, Kind, Origin, ProjectKey, Unjoined,
};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use serde::Deserialize;

use crate::manifest::{Package, Unread, digest};

/// The key of the project whose Secure Boot db certificate, in DER, is
/// `certificate`: by its SHA-256 (decision 0318 point 4, Q-405).
#[must_use]
pub fn project_key(certificate: &[u8]) -> ProjectKey {
    ProjectKey::of_certificate_digest(digest(certificate))
}

/// The fields of a record [`read`] reads, and no other.
#[derive(Deserialize)]
struct Record {
    configuration: String,
    atomos: String,
    commit: Option<String>,
    packages: Vec<Package>,
    laid: Vec<Laid>,
}

/// One thing a record says atomos laid.
#[derive(Deserialize)]
struct Laid {
    name: String,
    kind: Kind,
    files: Vec<File>,
}

/// One file of a thing atomos laid.
#[derive(Deserialize)]
struct File {
    path: String,
    sha256: String,
}

/// What the image whose record is `text` carries, signed under `key`, its
/// project's: the key of every package of it atomos built. The image is
/// named by its configuration.
///
/// # Errors
///
/// [`Unread`] for text that is no record of a build.
pub fn read(text: &str, key: &ProjectKey) -> Result<Carried, Unread> {
    let record: Record = atomos_json::from_str(text).map_err(|error| Unread {
        why: atomos_error::said(&error),
    })?;
    let mut things = Vec::new();
    let mut unverified = Vec::new();
    for package in record.packages {
        let origin = match (package.built_from, package.source) {
            (Some(address), _) => Some(Origin::Built(address)),
            (None, Some(source)) => Some(Origin::Source {
                name: source.name,
                version: source.version,
            }),
            (None, None) => None,
        };
        let identity = Identity::Package {
            name: package.name,
            version: package.version,
            architecture: package.architecture,
            signed: matches!(origin, Some(Origin::Built(_))).then(|| key.clone()),
        };
        match package.sha256 {
            Some(sha256) => things.push((identity, Build { sha256, origin })),
            None => unverified.push(identity),
        }
    }
    for laid in record.laid {
        for file in laid.files {
            things.push((
                Identity::Laid {
                    thing: laid.name.clone(),
                    kind: laid.kind,
                    path: matches!(laid.kind, Kind::Tree | Kind::Firmware).then_some(file.path),
                    atomos: record.atomos.clone(),
                    commit: record.commit.clone(),
                },
                Build {
                    sha256: file.sha256,
                    origin: None,
                },
            ));
        }
    }
    Ok(Carried {
        image: record.configuration,
        things,
        unverified,
    })
}

/// `image`, a build of a run, entered into `directory` -- the run's, shared
/// by every build of it, in whatever process -- and joined to every image
/// entered there ([`Concordance::joined_to_entered`]). Its summary is
/// written as a file of its own, named by its SHA-256 and put in place
/// whole, before any file there is read: of any two builds, the one that
/// reads later reads both.
///
/// # Errors
///
/// [`Unjoined::Unwritten`] where its file cannot be written; else as
/// [`Concordance::joined_to_entered`].
pub fn entered(directory: &Path, image: &Carried) -> Result<Concordance, Unjoined> {
    let summary = image.summary();
    let named = directory.join(format!("{}{ENTERED}", digest(summary.as_bytes())));
    let unwritten = |path: &Path| {
        let path = path.to_owned();
        move |error: std::io::Error| Unjoined::Unwritten {
            path,
            why: atomos_error::said(&error),
        }
    };
    std::fs::create_dir_all(directory).map_err(unwritten(directory))?;
    // Put in its place whole, by the one replacement of a file's content: a
    // reader finds it whole or not at all.
    replace(
        &named,
        Attributes::masked(0o666),
        Existing::Replaced,
        |mut file| file.write_all(summary.as_bytes()),
    )
    .map_err(unwritten(&named))?;
    Concordance::joined_to_entered(directory, image)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::LazyLock;

    use atomos_concordance::{
        Build, Carried, Concordance, Identity, Kind, Origin, ProjectKey, RUN_DIRECTORY, Unjoined,
    };

    use crate::manifest::tests::a_record;
    use crate::manifest::{LaidFile, Manifest, Package, Source};

    /// The commit the records [`carried`] writes were built from.
    const COMMIT: &str = "cbd3c90bff";

    /// The key of the project the images [`carried`] reads are signed under.
    fn key() -> ProjectKey {
        super::project_key(b"the project's db certificate")
    }

    /// The package `name` at `version`, from Debian's source package of the
    /// same name and version, whose `.deb` has the SHA-256 `sha256`.
    fn package(name: &str, version: &str, sha256: &str) -> Package {
        Package {
            name: name.to_owned(),
            version: version.to_owned(),
            architecture: "amd64".to_owned(),
            sha256: Some(sha256.to_owned()),
            path: Some(format!("debian/pool/main/{name}_{version}_amd64.deb")),
            built_from: None,
            source: Some(Source {
                name: name.to_owned(),
                version: version.to_owned(),
            }),
            built_using: Vec::new(),
            static_built_using: Vec::new(),
        }
    }

    /// The thing `name` of `kind`, laid in `part`, of `files`: each a place
    /// and the SHA-256 of its bytes.
    fn laid(
        name: &str,
        kind: Kind,
        part: Option<&'static str>,
        files: &[(&str, &str)],
    ) -> crate::manifest::Laid {
        crate::manifest::Laid {
            name: name.to_owned(),
            kind,
            part,
            files: files
                .iter()
                .map(|(path, sha256)| LaidFile {
                    path: (*path).to_owned(),
                    sha256: (*sha256).to_owned(),
                })
                .collect(),
            crates: None,
            version: None,
        }
    }

    /// The program `name`, laid at `/usr/lib/atomos/<name>` in the system,
    /// its bytes of the SHA-256 `sha256`.
    fn program(name: &str, sha256: &str) -> crate::manifest::Laid {
        laid(
            name,
            Kind::Program,
            None,
            &[(&format!("/usr/lib/atomos/{name}"), sha256)],
        )
    }

    /// The record of an image of the configuration `image`, as a build
    /// writes it ([`Manifest::json`]), carrying `packages` and `laid`, read
    /// back.
    fn carried(image: &str, packages: Vec<Package>, laid: Vec<crate::manifest::Laid>) -> Carried {
        carried_under(&key(), image, packages, laid)
    }

    /// [`carried`], of an image signed under `key`.
    fn carried_under(
        key: &ProjectKey,
        image: &str,
        packages: Vec<Package>,
        laid: Vec<crate::manifest::Laid>,
    ) -> Carried {
        /// The record every image's is begun from, begun once.
        static BEGUN: LazyLock<Manifest> = LazyLock::new(a_record);
        let mut record = BEGUN.clone();
        record.configuration = image.to_owned();
        record.commit = Some(COMMIT.to_owned());
        record.packages = packages;
        record.laid = laid;
        super::read(&record.json(), key).expect("a record a build writes reads")
    }

    /// The identity of the program `name` in the records [`carried`] writes,
    /// wherever it is laid.
    fn the_program(name: &str) -> Identity {
        Identity::Laid {
            thing: name.to_owned(),
            kind: Kind::Program,
            path: None,
            atomos: env!("CARGO_PKG_VERSION").to_owned(),
            commit: Some(COMMIT.to_owned()),
        }
    }

    /// The identity of the package `name` at `version`.
    fn the_package(name: &str, version: &str) -> Identity {
        Identity::Package {
            name: name.to_owned(),
            version: version.to_owned(),
            architecture: "amd64".to_owned(),
            signed: None,
        }
    }

    /// The identity of the package `name` at `version` atomos built, signed
    /// under `key`.
    fn the_built_package(name: &str, version: &str, key: &ProjectKey) -> Identity {
        Identity::Package {
            name: name.to_owned(),
            version: version.to_owned(),
            architecture: "amd64".to_owned(),
            signed: Some(key.clone()),
        }
    }

    /// The package `name` at `version` as atomos builds it, from the source
    /// it pins, whose `.deb` has the SHA-256 `sha256`.
    fn built(name: &str, version: &str, sha256: &str) -> Package {
        let mut built = package(name, version, sha256);
        built.path = None;
        built.built_from = Some(format!("https://example.org/{name}-{version}.tar.gz"));
        built
    }

    /// The images by their names.
    fn images(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// Verifies: REQ-BUILD-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_record_is_read_for_every_package_and_every_file_laid() {
        let mut record: Manifest = a_record();
        record.commit = None;
        record.packages = vec![package("libc6", "2.41-12", "aa")];
        let mut built = package("atomos-openzfs", "2.4.0", "cc");
        built.path = None;
        built.built_from =
            Some("https://github.com/openzfs/zfs/releases/zfs-2.4.0.tar.gz".to_owned());
        let mut unnamed = package("local", "1", "dd");
        unnamed.sha256 = None;
        unnamed.path = None;
        unnamed.source = None;
        let mut sourceless = package("rescue", "1", "ee");
        sourceless.source = None;
        record.packages.extend([built, unnamed, sourceless]);
        record.laid = vec![laid(
            "atomos-manual",
            Kind::Tree,
            None,
            &[
                ("/usr/share/doc/atomos/manual/z.html", "02"),
                ("/usr/share/doc/atomos/manual/a.html", "01"),
            ],
        )];
        let carried = super::read(&record.json(), &key()).expect("read");
        assert_eq!(carried.image, "gw");
        let manual = |path: &str| Identity::Laid {
            thing: "atomos-manual".to_owned(),
            kind: Kind::Tree,
            path: Some(path.to_owned()),
            atomos: env!("CARGO_PKG_VERSION").to_owned(),
            commit: None,
        };
        let source = |name: &str, version: &str| {
            Some(Origin::Source {
                name: name.to_owned(),
                version: version.to_owned(),
            })
        };
        assert_eq!(
            carried.things,
            vec![
                (
                    the_package("libc6", "2.41-12"),
                    Build {
                        sha256: "aa".to_owned(),
                        origin: source("libc6", "2.41-12"),
                    }
                ),
                (
                    the_built_package("atomos-openzfs", "2.4.0", &key()),
                    Build {
                        sha256: "cc".to_owned(),
                        origin: Some(Origin::Built(
                            "https://github.com/openzfs/zfs/releases/zfs-2.4.0.tar.gz".to_owned()
                        )),
                    }
                ),
                (
                    the_package("rescue", "1"),
                    Build {
                        sha256: "ee".to_owned(),
                        origin: None,
                    }
                ),
                (
                    manual("/usr/share/doc/atomos/manual/z.html"),
                    Build {
                        sha256: "02".to_owned(),
                        origin: None,
                    }
                ),
                (
                    manual("/usr/share/doc/atomos/manual/a.html"),
                    Build {
                        sha256: "01".to_owned(),
                        origin: None,
                    }
                ),
            ]
        );
        assert_eq!(carried.unverified, vec![the_package("local", "1")]);
    }

    /// Verifies: REQ-BUILD-2. Technique: partition. Oracle: specification.
    #[test]
    fn text_that_is_no_record_is_said_to_be_none() {
        let unread = super::read("<html>", &key()).expect_err("no record");
        assert!(
            atomos_error::said(&unread).starts_with("it is not the record of a build: "),
            "{}",
            atomos_error::said(&unread)
        );
    }

    /// `atomos-init` as a build lays it into the initramfs, at `/init`, and
    /// as it would lie in the system, were it laid there too, at
    /// `/usr/lib/atomos/atomos-init`: each of the bytes of the SHA-256 its
    /// pair names.
    fn init_in_both_parts(initramfs: &str, system: &str) -> Vec<crate::manifest::Laid> {
        vec![
            laid(
                "atomos-init",
                Kind::Program,
                Some("initramfs"),
                &[("/init", initramfs)],
            ),
            program("atomos-init", system),
        ]
    }

    /// Verifies: REQ-BUILD-1, REQ-BUILD-2. Technique: partition. Oracle: specification.
    #[test]
    fn one_program_in_the_system_and_the_initramfs_of_one_image_is_one_build_there_too() {
        let refused = Concordance::of(&[carried("gw", Vec::new(), init_in_both_parts("01", "02"))])
            .expect_err("two builds in one image, at two places");
        assert_eq!(refused.divergences.len(), 1);
        assert_eq!(
            refused.divergences[0].to_string(),
            format!(
                "the program atomos-init of atomos {} ({COMMIT}) is 2 builds:\n  01, in gw\n  02, \
                 in gw",
                env!("CARGO_PKG_VERSION")
            )
        );
        let held = Concordance::of(&[carried("gw", Vec::new(), init_in_both_parts("01", "01"))])
            .expect("one build in both parts");
        assert_eq!(
            held.iter()
                .map(|(identity, entry)| (identity.clone(), entry.build.sha256.clone()))
                .collect::<Vec<_>>(),
            vec![(the_program("atomos-init"), "01".to_owned())]
        );
    }

    // The run's directory (`super::entered`): each image entered as a
    // file before any is read, files being written passed over, anything
    // else in the directory refused, and a directory that cannot be written
    // said so.

    /// Verifies: REQ-BUILD-695. Technique: scenario. Oracle: specification.
    #[test]
    fn each_image_entered_is_joined_to_every_image_entered_before_it() {
        let run = tempfile::tempdir().expect("a run's directory");
        let directory = run.path().join(RUN_DIRECTORY);
        let first = super::entered(
            &directory,
            &carried("hub", Vec::new(), vec![program("atomos-pools", "01")]),
        )
        .expect("the first image of the run");
        assert_eq!(
            first
                .get(&the_program("atomos-pools"))
                .map(|entry| entry.images.clone()),
            Some(images(&["hub"]))
        );
        let second = super::entered(
            &directory,
            &carried("files", Vec::new(), vec![program("atomos-pools", "01")]),
        )
        .expect("one build of it");
        assert_eq!(
            second
                .get(&the_program("atomos-pools"))
                .map(|entry| entry.images.clone()),
            Some(images(&["files", "hub"]))
        );
        let third = super::entered(
            &directory,
            &carried("gw", Vec::new(), vec![program("atomos-pools", "02")]),
        )
        .expect_err("another build of it");
        let Unjoined::Diverged(diverged) = &third else {
            panic!("refused for another reason: {}", atomos_error::said(&third));
        };
        assert_eq!(
            diverged.divergences[0]
                .builds
                .iter()
                .map(|(build, images)| (build.sha256.clone(), images.clone()))
                .collect::<Vec<_>>(),
            vec![
                ("01".to_owned(), images(&["files", "hub"])),
                ("02".to_owned(), images(&["gw"])),
            ]
        );
        // The same image entered again is the one file it was.
        super::entered(
            &directory,
            &carried("hub", Vec::new(), vec![program("atomos-pools", "01")]),
        )
        .expect_err("the run holds gw's build still");
        assert_eq!(
            std::fs::read_dir(&directory)
                .expect("the run's images")
                .count(),
            3,
            "an image's file, named by what it says, is written once"
        );
        // Each file named by the SHA-256 of what it says, as the run's
        // record is read back.
        for entered in atomos_concordance::every_image_entered(&directory).expect("read") {
            assert_eq!(
                entered.name,
                crate::manifest::digest(entered.image.summary().as_bytes())
            );
        }
    }

    /// Verifies: REQ-BUILD-695. Technique: scenario. Oracle: invariant.
    #[test]
    fn of_two_builds_entered_at_once_the_later_reads_the_other_and_is_refused() {
        // Two processes' builds of one run, here two threads, each with
        // another build of one program: of any two, the one that reads later
        // read the other's file, written before the earlier one read. Never
        // both joined; tried often, in a directory of its own each time.
        for _ in 0..64 {
            let run = tempfile::tempdir().expect("a run's directory");
            let directory = run.path().join(RUN_DIRECTORY);
            let outcomes: Vec<Result<Concordance, Unjoined>> = std::thread::scope(|scope| {
                let entering = ["01", "02"].map(|sha256| {
                    let directory = &directory;
                    scope.spawn(move || {
                        super::entered(
                            directory,
                            &carried(sha256, Vec::new(), vec![program("atomos-pools", sha256)]),
                        )
                    })
                });
                entering
                    .into_iter()
                    .map(|thread| thread.join().expect("the build's thread ends"))
                    .collect()
            });
            assert!(
                !outcomes.iter().all(Result::is_ok),
                "both builds were joined, each without the other's"
            );
            for outcome in &outcomes {
                if let Err(refused) = outcome {
                    assert!(
                        matches!(refused, Unjoined::Diverged(_)),
                        "refused for another reason than the other's build: {}",
                        atomos_error::said(refused)
                    );
                }
            }
        }
    }

    /// Verifies: REQ-BUILD-695. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_still_being_written_is_passed_over_and_any_other_file_refused() {
        let run = tempfile::tempdir().expect("a run's directory");
        let directory = run.path().join(RUN_DIRECTORY);
        std::fs::create_dir_all(&directory).expect("the directory");
        std::fs::write(directory.join(".partial.1"), "{").expect("a file being written");
        let gw = carried("gw", Vec::new(), vec![program("atomos-pools", "01")]);
        super::entered(&directory, &gw).expect("the file being written is no image yet");

        std::fs::write(directory.join("stray.txt"), "").expect("a stray file");
        let refused = super::entered(&directory, &gw).expect_err("a stray file");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "the run's images entered could not be read at {}: it is no image entered, whose \
                 files end in .json",
                directory.join("stray.txt").display()
            )
        );
        std::fs::remove_file(directory.join("stray.txt")).expect("taken away");

        std::fs::write(directory.join("broken.json"), "{").expect("a file that is no summary");
        let refused = super::entered(&directory, &gw).expect_err("no summary");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with(&format!(
                "the run's images entered could not be read at {}: it is not what an image \
                 carries, as a build enters it: ",
                directory.join("broken.json").display()
            )),
            "{said}"
        );
        std::fs::remove_file(directory.join("broken.json")).expect("taken away");

        std::fs::create_dir(directory.join("unreadable.json")).expect("a directory by that name");
        let refused = super::entered(&directory, &gw).expect_err("a directory");
        assert!(
            matches!(&refused, Unjoined::Unread { path, .. } if *path == directory.join("unreadable.json")),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: REQ-BUILD-695. Technique: partition. Oracle: specification.
    #[test]
    fn a_run_s_directory_that_cannot_be_written_is_said_so() {
        let run = tempfile::tempdir().expect("a run's directory");
        let directory = run.path().join(RUN_DIRECTORY);
        // A file where the directory would be.
        std::fs::write(&directory, "").expect("a file in its place");
        let refused = super::entered(
            &directory,
            &carried("gw", Vec::new(), vec![program("atomos-pools", "01")]),
        )
        .expect_err("no directory");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with(&format!(
                "what the image carries could not be entered as {}: ",
                directory.display()
            )),
            "{said}"
        );
    }

    /// The seed of the fuzz target `read_build_record` that is a summary, as
    /// [`Carried::summary`] writes it: an image of a package of an archive,
    /// one atomos built, one no checksum names, a program and a tree's file.
    fn summary_seed() -> String {
        let mut unnamed = package("local", "1", "-");
        unnamed.sha256 = None;
        carried(
            "gw",
            vec![
                package("libc6", "2.41-12", &"aa".repeat(32)),
                built("atomos-openzfs", "2.4.0", &"bb".repeat(32)),
                unnamed,
            ],
            vec![
                program("atomos-pools", &"01".repeat(32)),
                laid(
                    "atomos-manual",
                    Kind::Tree,
                    None,
                    &[("/usr/share/doc/atomos/manual/index.html", &"02".repeat(32))],
                ),
            ],
        )
        .summary()
    }

    /// Verifies: REQ-BUILD-695. Technique: syntax. Oracle: specification.
    ///
    /// The seed `summary.json` of the fuzz target `read_build_record`, held
    /// byte for byte to what [`Carried::summary`] writes now --
    /// `ATOMOS_BLESS=1 cargo test -p atomos-engine --lib carried` writes it
    /// again -- and read back as the image it says.
    #[test]
    fn the_fuzz_target_s_summary_seed_is_written_by_the_summary_s_writer() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fuzz/corpus/read_build_record/summary.json");
        let seed = summary_seed();
        atomos_testkit::golden::held(&path, &seed);
        let read = Carried::read_summary(&seed).expect("the seed reads");
        assert_eq!(read.image, "gw");
        assert_eq!(read.things.len(), 4);
        assert_eq!(read.unverified, vec![the_package("local", "1")]);
    }
}
