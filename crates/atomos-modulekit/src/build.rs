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
    /// The bytes of the download `name` of the step being run, held to the
    /// file the engine pinned for it ([`crate::download`]): where an earlier
    /// build kept them, or fetched again from the address pinned.
    ///
    /// # Errors
    ///
    /// [`Refusal`]: a build that gives no step a download, and what
    /// [`crate::download::Downloads::downloaded`] refuses -- a module maps
    /// it with [`crate::module::Error::download`].
    pub fn downloaded(&self, name: &str) -> Result<Vec<u8>, Refusal> {
        self.sandbox
            .downloads()
            .ok_or_else(|| {
                Refusal(format!(
                    "this build gives no step a download, and this one asks for {name}"
                ))
            })?
            .downloaded(name)
    }

    /// The bytes of `entry`, one file of the step's download `name`, an
    /// archive: read as [`crate::download::Downloads::entry`] reads it.
    ///
    /// # Errors
    ///
    /// [`Refusal`]: a build that gives no step a download, and what
    /// [`crate::download::Downloads::entry`] refuses.
    pub fn entry(&self, name: &str, entry: &crate::download::Entry) -> Result<Vec<u8>, Refusal> {
        self.sandbox
            .downloads()
            .ok_or_else(|| {
                Refusal(format!(
                    "this build gives no step a download, and this one asks for {name}"
                ))
            })?
            .entry(name, entry)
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
    use crate::download::Downloads;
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

    impl Downloads for Giving {
        fn downloaded(&self, name: &str) -> Result<Vec<u8>, Refusal> {
            match name {
                "countries" => Ok(b"DE,1.0.0.0".to_vec()),
                other => Err(Refusal(format!("no download {other}"))),
            }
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
        assert_eq!(
            given.downloaded("countries").ok(),
            Some(b"DE,1.0.0.0".to_vec())
        );
        assert_eq!(
            given.downloaded("cities").map_err(|Refusal(why)| why),
            Err("no download cities".to_owned())
        );
        let none = Build {
            sandbox: &Refusing,
            ..given
        };
        assert_eq!(
            none.downloaded("countries").map_err(|Refusal(why)| why),
            Err("this build gives no step a download, and this one asks for countries".to_owned())
        );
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
