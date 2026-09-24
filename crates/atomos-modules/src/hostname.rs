// SPDX-License-Identifier: Apache-2.0

//! `hostname` — what the machine calls itself.
//!
//! The first module that does something a configuration asks for, and it is
//! deliberately the smallest one: what it demonstrates is [§5a], not
//! hostnames. It writes `/etc/hostname` by **calling the system-file module**
//! rather than by writing a file, so the conventions that module carries apply
//! here without this module knowing what they are.
//!
//! [§5a]: ../../../CONTRIBUTING.md

use atomos_config::Config;
use atomos_modulekit::{Build, Error, Module, Step};

use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "hostname";

/// Where the name lives.
const PATH: &str = "/etc/hostname";

/// The module.
#[derive(Debug)]
pub struct Hostname;

impl Module for Hostname {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u32 {
        1
    }

    fn after(&self) -> &'static [&'static str] {
        // The conventions it writes through have to be registered, or the
        // declaration that this module calls them is only a comment.
        &[systemfile::ID]
    }

    fn steps(&self, config: &Config) -> Result<Vec<Step>, Error> {
        // Defaulted to the build name, which is what the derived expectation
        // claims too -- the two have to agree, or the image is checked against
        // something it was never asked to be.
        let name = config
            .system
            .as_ref()
            .and_then(|system| system.hostname.as_ref())
            .map_or(config.name.value.as_str(), |hostname| {
                hostname.value.as_str()
            });

        Ok(vec![
            Step::new(ID, format!("call the machine {name}")).with("hostname", name),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let rootfs = &mut *build.image;

        let Some(name) = step.inputs.get("hostname") else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with no hostname in it, which the planner does not produce"
                    .to_owned(),
            });
        };

        systemfile::install(
            rootfs,
            &SystemFile {
                path: PATH.to_owned(),
                contents: name.clone(),
                because: "system.hostname".to_owned(),
            },
        )
    }
}
