// SPDX-License-Identifier: Apache-2.0

//! What a module is given while it works.
//!
//! Three things, and they are three because they are three different kinds of
//! thing: the **image** it is building, the **tree the configuration came
//! with**, and a **sandbox** for the one module whose work is running somebody
//! else's program.
//!
//! Handed over together rather than as three arguments, so that what a module
//! is given can grow — the cache, a log, whatever a later paragraph asks for —
//! without every module in the standard library changing shape for it.

use crate::rootfs::Rootfs;
use crate::sandbox::{Refusal, Sandbox};
use crate::sources::Sources;

/// The build, from inside a module.
pub struct Build<'a> {
    /// The image, as every step before this one left it.
    pub image: &'a mut Rootfs,
    /// The files the configuration shipped beside itself, as far as the
    /// step declared it reads them ([`Sources::declared`]). Reading them is
    /// allowed here and nowhere else: a plan has to be derivable without a
    /// filesystem, and doing the work cannot be.
    pub sources: &'a Sources,
    /// Where a program may be run against the image (§15.5). A build that has
    /// no sandbox has one that refuses, which is an answer rather than a
    /// silence.
    pub sandbox: &'a dyn Sandbox,
    /// Which module wrote which path, up to the step before this one.
    ///
    /// What a module that runs somebody else's software compares against, so
    /// that a package replacing one of our files is a build that stops rather
    /// than an image nobody looks at (§12).
    pub written: &'a crate::written::Written,
}

impl Build<'_> {
    /// What the build's downloads are asked of: the downloads the sandbox
    /// gives, held to the files the engine pinned ([`crate::download`]) --
    /// where an earlier build kept them, or fetched again from the address
    /// pinned.
    ///
    /// Private: a module has a download, or a file of one, only by laying it
    /// ([`Self::lay`], [`Self::lay_entry`]), so that no downloaded byte
    /// enters the image unnamed by the record.
    ///
    /// # Errors
    ///
    /// [`Refusal`]: a build that gives no step a download.
    fn downloads(&self, name: &str) -> Result<&dyn crate::download::Downloads, Refusal> {
        self.sandbox.downloads().ok_or_else(|| {
            Refusal(format!(
                "this build gives no step a download, and this one asks for {name}"
            ))
        })
    }

    /// Lay the download `name` of `step` as it is where the step says it
    /// lays it ([`crate::step::Step::laying`]), with its mode: the one way a
    /// downloaded file enters the image as it is, so that the record names
    /// it -- from the plan, by the same place -- as a component of the
    /// image's bill (decision 0162's inventory, roadmap M15.69). Its bytes
    /// come back, for a module that makes more of them.
    ///
    /// # Errors
    ///
    /// [`crate::module::Error::Unsupported`] for a name the step does not
    /// download; a build that gives no step
    /// a download, and what [`crate::download::Downloads::downloaded`]
    /// refuses ([`crate::module::Error::Download`]); and the tree's refusal
    /// to write there ([`crate::module::Error::Tree`]).
    pub fn lay(
        &mut self,
        step: &crate::step::Step,
        name: &str,
    ) -> Result<Vec<u8>, crate::module::Error> {
        self.laid_down(step, name, None)
    }

    /// Lay `entry`, one file of the download `name` of `step`, an archive,
    /// where the step says it lays it ([`crate::step::Step::laying_entry`]),
    /// with its mode, as [`Self::lay`] lays a download whole: the one way a
    /// file of a downloaded archive enters the image, read as
    /// [`crate::download::Downloads::entry`] reads it -- the archive held to
    /// its pin, the file to its own SHA-256 -- so that the record names the
    /// file, from the plan, as a component of the image's bill. Its bytes
    /// come back.
    ///
    /// # Errors
    ///
    /// [`crate::module::Error::Unsupported`] for a file the step does not
    /// lay of that download, as it pinned it; a build that gives no step a
    /// download, and what [`crate::download::Downloads::entry`] refuses
    /// ([`crate::module::Error::Download`]); and the tree's refusal to write
    /// there ([`crate::module::Error::Tree`]).
    pub fn lay_entry(
        &mut self,
        step: &crate::step::Step,
        name: &str,
        entry: &crate::download::Entry,
    ) -> Result<Vec<u8>, crate::module::Error> {
        self.laid_down(step, name, Some(entry))
    }

    /// [`Self::lay`] and [`Self::lay_entry`]: the download `name` of `step`,
    /// or its file `entry`, laid where the step says.
    fn laid_down(
        &mut self,
        step: &crate::step::Step,
        name: &str,
        entry: Option<&crate::download::Entry>,
    ) -> Result<Vec<u8>, crate::module::Error> {
        let module = step.module;
        let laying = step
            .laid(name, entry)
            .ok_or_else(|| crate::module::Error::Unsupported {
                module,
                problem: match entry {
                    None => format!(
                        "a step that downloads nothing named {name}: what a step downloads and \
                         where it lays it it says at the plan (`Step::laying`)"
                    ),
                    Some(entry) => format!(
                        "a step that lays no file {} of a download {name} as it pins it: which \
                         file of an archive a step lays, and where, it says at the plan \
                         (`Step::laying_entry`)",
                        entry.name
                    ),
                },
            })?;
        let laid = crate::download::Laid::new();
        let bytes = self
            .downloads(name)
            .and_then(|downloads| match entry {
                None => downloads.downloaded(name, laid),
                Some(entry) => downloads.entry(name, entry, laid),
            })
            .map_err(|refusal| crate::module::Error::download(module, name, refusal))?;
        self.image
            .write(&laying.path, &bytes, laying.mode)
            .map_err(|error| {
                crate::module::Error::tree(module, format!("laying {} down", laying.path), error)
            })?;
        Ok(bytes)
    }
}

impl std::fmt::Debug for Build<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Build")
            .field("image", &self.image.len())
            .field("sources", &self.sources.root())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {

    use super::Build;
    use crate::download::{Downloads, Entry, Laid};
    use crate::rootfs::Rootfs;
    use crate::sandbox::{Grant, Refusal, Refusing, Sandbox};
    use crate::sources::Sources;
    use crate::written::Written;

    /// A sandbox that gives one download, `countries`, and refuses every
    /// program.
    struct Giving;

    impl Sandbox for Giving {
        fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
            Refusing.run(image, grant)
        }

        fn downloads(&self) -> Option<&dyn Downloads> {
            Some(self)
        }
    }

    /// The face [`Giving`] gives of its archive `faces`.
    const FACE: Entry = Entry {
        name: "AFace/AFace[wght].ttf",
        size: 4,
        sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    };

    impl Downloads for Giving {
        fn downloaded(&self, name: &str, _: Laid) -> Result<Vec<u8>, Refusal> {
            match name {
                "countries" => Ok(b"DE,1.0.0.0".to_vec()),
                other => Err(Refusal(format!("no download {other}"))),
            }
        }

        fn entry(&self, name: &str, entry: &Entry, _: Laid) -> Result<Vec<u8>, Refusal> {
            if (name, entry) == ("faces", &FACE) {
                return Ok(b"face".to_vec());
            }
            Err(Refusal(format!(
                "no file {} of a download {name}",
                entry.name
            )))
        }
    }

    /// A build's downloads that read no archive: what a [`Downloads`] that
    /// says nothing of the files of one answers.
    struct Whole;

    impl Downloads for Whole {
        fn downloaded(&self, name: &str, _: Laid) -> Result<Vec<u8>, Refusal> {
            Err(Refusal(format!("no download {name}")))
        }
    }

    #[test]
    fn a_step_takes_its_download_from_the_build_that_gives_one() {
        let (mut image, sources, written) = (Rootfs::new(), Sources::new("."), Written::default());
        let given = Build {
            image: &mut image,
            sources: &sources,
            sandbox: &Giving,
            written: &written,
        };
        let downloaded = |build: &Build<'_>, name| {
            build
                .downloads(name)
                .and_then(|downloads| downloads.downloaded(name, Laid::new()))
                .map_err(|Refusal(why)| why)
        };
        assert_eq!(
            downloaded(&given, "countries").ok(),
            Some(b"DE,1.0.0.0".to_vec())
        );
        assert_eq!(
            downloaded(&given, "cities"),
            Err("no download cities".to_owned())
        );
        let none = Build {
            sandbox: &Refusing,
            ..given
        };
        assert_eq!(
            downloaded(&none, "countries"),
            Err("this build gives no step a download, and this one asks for countries".to_owned())
        );
        // A build that reads no archive gives no file of one.
        assert_eq!(
            Whole
                .entry("faces", &FACE, Laid::new())
                .map_err(|Refusal(why)| why),
            Err(
                "this build reads no archive, and the step asks for AFace/AFace[wght].ttf of its \
                 download faces"
                    .to_owned()
            )
        );
        assert_eq!(
            Whole
                .downloaded("faces", Laid::new())
                .map_err(|Refusal(why)| why),
            Err("no download faces".to_owned())
        );
    }

    #[test]
    fn a_file_of_an_archive_is_laid_where_its_step_says_as_it_pins_it_and_nowhere_else() {
        // Requirement: a file of a downloaded archive enters the image by
        // the one call, at the place and mode its step planned for that
        // file as it pinned it (REQ-SEC-281). Technique: example and
        // breakers -- laid where planned; a file the step does not lay; the
        // file of that name pinned otherwise; one the build cannot give; a
        // build that gives no download. Oracle: the bytes the sandbox gives,
        // and the place and mode planned.
        use crate::download::Wanted;
        use crate::module::{Error, ModuleId};
        use crate::step::Step;

        let wanted = Wanted {
            name: "faces",
            template: "https://example.org/AFace-v1.zip",
            most: 1 << 10,
            sha256: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            git: None,
            version: None,
            purl: None,
            carried: None,
            module: None,
        };
        let licence = Entry {
            name: "LICENSE",
            ..FACE
        };
        let step = Step::new(
            ModuleId::new("faces"),
            "lay a face",
            crate::limit::Limit::minutes(1),
        )
        .laying_entry(wanted, FACE, "/usr/share/fonts/AFace.ttf", 0o644)
        .laying_entry(wanted, licence, "/usr/share/doc/faces/LICENSE", 0o644);
        let (mut image, sources, written) = (Rootfs::new(), Sources::new("."), Written::default());
        let mut build = Build {
            image: &mut image,
            sources: &sources,
            sandbox: &Giving,
            written: &written,
        };
        assert_eq!(
            build.lay_entry(&step, "faces", &FACE).expect("laid"),
            b"face".to_vec()
        );
        let other = Entry { size: 5, ..FACE };
        for (name, entry) in [("faces", &other), ("fonts", &FACE)] {
            let refused = build.lay_entry(&step, name, entry);
            assert!(
                matches!(&refused, Err(Error::Unsupported { problem, .. })
                    if problem.contains("Step::laying_entry")),
                "{refused:?}"
            );
        }
        // The whole archive is no file the step lays.
        assert!(matches!(
            build.lay(&step, "faces"),
            Err(Error::Unsupported { .. })
        ));
        let refused = build.lay_entry(&step, "faces", &licence);
        assert!(
            matches!(refused, Err(Error::Download { .. })),
            "{refused:?}"
        );
        let mut none = Build {
            sandbox: &Refusing,
            ..build
        };
        let refused = none.lay_entry(&step, "faces", &FACE);
        assert!(
            matches!(refused, Err(Error::Download { .. })),
            "{refused:?}"
        );
        let entry = image
            .entries()
            .get("usr/share/fonts/AFace.ttf")
            .expect("laid");
        assert_eq!(entry.mode, 0o644);
        assert_eq!(image.read("/usr/share/fonts/AFace.ttf"), Some(&b"face"[..]));
        assert_eq!(image.read("/usr/share/doc/faces/LICENSE"), None);
    }

    #[test]
    fn a_download_is_laid_where_its_step_says_with_its_mode_and_nowhere_else() {
        // Requirement: a download enters the image as it is by the one call,
        // at the place and mode its step planned (REQ-SEC-281). Technique:
        // example and breakers -- laid where planned; a name the step does
        // not download; one the build cannot give; a place the tree
        // refuses. Oracle: the bytes the sandbox gives, and the place and
        // mode planned.
        use crate::download::Wanted;
        use crate::module::{Error, ModuleId};
        use crate::step::Step;

        let wanted = |name| Wanted {
            name,
            template: "https://example.org/list.csv",
            most: 1 << 10,
            sha256: None,
            git: None,
            version: None,
            purl: None,
            carried: None,
            module: None,
        };
        let step = Step::new(
            ModuleId::new("threats"),
            "lay the countries",
            crate::limit::Limit::minutes(1),
        )
        .laying(wanted("countries"), "/usr/share/countries.gz", 0o644)
        .laying(wanted("cities"), "/usr/share/cities.gz", 0o644);
        let below_a_file = Step::new(
            ModuleId::new("threats"),
            "lay the countries below a file",
            crate::limit::Limit::minutes(1),
        )
        .laying(wanted("countries"), "/usr/share/countries.gz/inside", 0o644);
        let (mut image, sources, written) = (Rootfs::new(), Sources::new("."), Written::default());
        let mut build = Build {
            image: &mut image,
            sources: &sources,
            sandbox: &Giving,
            written: &written,
        };
        assert_eq!(
            build.lay(&step, "countries").expect("laid"),
            b"DE,1.0.0.0".to_vec()
        );
        assert!(matches!(
            build.lay(&step, "read"),
            Err(Error::Unsupported { .. })
        ));
        assert!(matches!(
            build.lay(&step, "cities"),
            Err(Error::Download { .. })
        ));
        // A path below a file the tree holds: the tree refuses it.
        let refused = build.lay(&below_a_file, "countries");
        assert!(matches!(refused, Err(Error::Tree { .. })), "{refused:?}");
        let entry = image.entries().get("usr/share/countries.gz").expect("laid");
        assert_eq!(entry.mode, 0o644);
        assert_eq!(
            image.read("/usr/share/countries.gz"),
            Some(&b"DE,1.0.0.0"[..])
        );
        assert_eq!(image.read("/usr/share/cities.gz"), None);
    }

    /// A build in a log says how many entries its image holds and where its
    /// sources are, and leaves the rest out. Partition: an empty image and
    /// one with a file; oracle: the `Debug` contract above (the image's
    /// entry count, the sources' root, `..` for the rest).
    #[test]
    fn a_build_in_a_log_says_its_image_size_and_its_sources() {
        let (mut image, sources, written) = (
            Rootfs::new(),
            Sources::new("/srv/config"),
            Written::default(),
        );
        let said = |image: &mut Rootfs| {
            format!(
                "{:?}",
                Build {
                    image,
                    sources: &sources,
                    sandbox: &Refusing,
                    written: &written,
                }
            )
        };
        assert_eq!(
            said(&mut image),
            r#"Build { image: 0, sources: "/srv/config", .. }"#
        );
        image
            .write("/etc/hostname", b"host\n", 0o644)
            .expect("written");
        let entries = image.len();
        assert_eq!(
            said(&mut image),
            format!(r#"Build {{ image: {entries}, sources: "/srv/config", .. }}"#)
        );
    }
}
