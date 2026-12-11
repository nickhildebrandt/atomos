// SPDX-License-Identifier: Apache-2.0

//! `trust` -- the instance's own root among a machine's authorities (round 15,
//! the project's derivation).
//!
//! Where a machine of a project serves a site with a certificate of the
//! internal CA, every machine of the project is to reach it as a device that
//! was given the root does: the root, as the build that made it wrote it, is put
//! where Debian's `ca-certificates` takes a local authority from, and Debian's
//! own `update-ca-certificates` puts it in the bundle every client reads --
//! curl, OpenSSL, `GnuTLS` and the Rust programs alike. Not a field: a machine
//! of the project does not choose to trust the project.

use std::collections::BTreeMap;

use atomos_config::project::Trust;
use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "trust";

/// Debian's authorities, and the program that makes the bundle of them.
const PACKAGE: &str = "ca-certificates";

/// The module.
#[derive(Debug)]
pub struct TrustModule;

impl Module for TrustModule {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        &[apt::ID]
    }

    fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        // A root not made is a warning of the configuration's, and nothing to
        // put in.
        let Some(root) = config.trust.as_ref().and_then(|trust| trust.root.as_ref()) else {
            return Ok(Vec::new());
        };
        Ok(vec![
            apt::installing(
                Step::new(ID, "Trust the instance's root", crate::limits::INSTALLS),
                [PACKAGE],
            )
            .with("root", root)
            .declared("trust", None),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let root = step.inputs.get("root").ok_or_else(|| Error::Unsupported {
            module: ID,
            problem: "a step with no root in it, which the planner does not produce".to_owned(),
        })?;
        // A certificate is a value: a comment before it is text in front of
        // the authority every client reads, and its claim asks it whole.
        systemfile::install_value(
            build.image,
            &SystemFile {
                path: Trust::FILE.to_owned(),
                contents: root.clone(),
                because: "the instance's root, which every machine of the project trusts \
                          (round 15)"
                    .to_owned(),
            },
        )?;
        apt::install(
            build,
            &Request {
                packages: vec![PACKAGE.to_owned()],
            },
        )?;
        // Installed before this step or by it, the bundle is made again with
        // the root in it.
        build
            .sandbox
            .run(
                build.image,
                &[vec!["/usr/sbin/update-ca-certificates".to_owned()]],
                &BTreeMap::from([(
                    "PATH".to_owned(),
                    "/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
                )]),
            )
            .map_err(|refusal| Error::sandboxed(ID, "putting the root in the bundle", refusal))
    }
}
