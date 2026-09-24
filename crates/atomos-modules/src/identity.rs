// SPDX-License-Identifier: Apache-2.0

//! `identity` — what an image says it is, to anybody who has only the image.
//!
//! A machine that somebody inherits, or finds in a rack, has no configuration
//! file beside it. What it has is `/usr/lib/os-release`, which every tool on a
//! Linux system reads and which a boot menu shows. So the build's `name` and
//! `description` go there, and the two derived claims about them
//! (`identity:image_id`, `identity:pretty_name`) become true rather than
//! aspirational.
//!
//! ## The one file this project writes on top of a package's
//!
//! [`crate::systemfile`]'s rule is that a configuration file is not dropped on
//! top of a path a package owns, because the next upgrade fights over it. This
//! is the exception, and it is narrow enough to state in one paragraph:
//!
//! - There is **no fragment directory**. `os-release` is one file by
//!   specification; there is nowhere else to put a line.
//! - It is **no longer the distribution's statement**. The file answers "what
//!   is this system", and this system is an atomos image that happens to have
//!   been assembled out of Debian packages.
//! - Nothing upgrades in place. The image is replaced whole, so the fight the
//!   rule prevents cannot happen here.
//!
//! What is kept is everything the distribution said about *itself* — `ID`,
//! `VERSION_ID`, the URLs — because that is still true and a tool that looks
//! up "which distribution's packages am I holding" should still find the
//! answer. `IMAGE_ID` and `IMAGE_VERSION` exist in the specification for
//! exactly this layering, and `PRETTY_NAME` is what a person sees.

use std::fmt::Write as _;

use atomos_config::Config;
use atomos_modulekit::{Build, Error, Module, Step};

use crate::apt;
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "identity";

/// The file every tool on the system reads. `/etc/os-release` is a symbolic
/// link to it, so writing this writes both.
const OS_RELEASE: &str = "/usr/lib/os-release";

/// The key this module always owns. A line starting with it is replaced.
///
/// `PRETTY_NAME` is the other one and it is **conditional**: it is replaced
/// only where the configuration has a description to put there. A build that
/// says nothing about itself keeps the distribution's, because a boot menu
/// with an empty entry is worse than one naming the distribution.
const OURS: &str = "IMAGE_ID=";

/// The module.
#[derive(Debug)]
pub struct Identity;

impl Module for Identity {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u32 {
        1
    }

    fn after(&self) -> &'static [&'static str] {
        // After the packages, because a package could in principle bring its
        // own opinion about this file and the last word should be ours.
        &[systemfile::ID, apt::ID, crate::packages::ID]
    }

    fn steps(&self, config: &Config) -> Result<Vec<Step>, Error> {
        let mut step = Step::new(ID, format!("say this image is {}", config.name.value))
            .with("name", &config.name.value);
        if let Some(description) = &config.description {
            step = step.with("description", description);
        }
        Ok(vec![step])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let Some(name) = step.inputs.get("name") else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with no name in it, which the planner does not produce -- \
                          every configuration has a name, because the schema refuses one without"
                    .to_owned(),
            });
        };

        // What the distribution said, minus the lines this module owns. A file
        // that is not there is not an error: what matters is what comes out,
        // and a base image without one would simply have nothing to keep.
        let inherited: String = build
            .image
            .read(OS_RELEASE)
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            .unwrap_or_default();

        let described = step.inputs.get("description");
        let mut contents = String::with_capacity(inherited.len() + 128);
        for line in inherited.lines() {
            if line.starts_with(OURS) {
                continue;
            }
            if described.is_some() && line.starts_with("PRETTY_NAME=") {
                continue;
            }
            contents.push_str(line);
            contents.push('\n');
        }

        if let Some(description) = described {
            let _ = writeln!(contents, "PRETTY_NAME=\"{description}\"");
        }
        let _ = writeln!(contents, "IMAGE_ID={name}");

        systemfile::install(
            build.image,
            &SystemFile {
                path: OS_RELEASE.to_owned(),
                contents,
                because: "name and description, which is how an image nobody has the \
                          configuration for still says what it is"
                    .to_owned(),
            },
        )
    }
}
