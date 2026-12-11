// SPDX-License-Identifier: Apache-2.0

//! `keyring` -- what `atomos-keyring`, the open vault on a running machine
//! ([decision 0031](../../../docs/decisions/0031-the-vault-opened-at-boot.md)),
//! needs of the image: the libraries it is linked against, from Debian
//! ([decision 0039](../../../docs/decisions/0039-linked-against-debian.md)).
//!
//! The program, its vault and its unit are not written here: the build puts
//! them into the image with the vault the configuration names, and refuses an
//! image that lacks a library the program asks for. What this module does is
//! make sure the image has it by asking for its package -- rather than
//! counting on a package somebody else asked for to bring it along (§6a:
//! nothing in the shadow).

use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};

/// The name the configuration and the build log use.
pub const ID: &str = "keyring";

/// Debian's packages of the libraries the program is linked against, beside
/// the C library every image has: OpenSSL, which the vault derives, opens and
/// seals with (decision 0040), and libdbus, which NetworkManager is answered
/// through (decision 0041).
pub const LINKS: &[&str] = &["libssl3t64", "libdbus-1-3"];

/// The module.
#[derive(Debug)]
pub struct Keyring;

impl Module for Keyring {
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

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // The keyring comes with the vault, and with nothing else.
        let Some(vault) = &config.vault else {
            return Ok(Vec::new());
        };
        Ok(vec![
            apt::installing(
                Step::new(
                    ID,
                    "Install the libraries atomos-keyring links",
                    crate::limits::INSTALLS,
                ),
                LINKS.iter().copied(),
            )
            .declared("vault", at(vault))
            .with("installs", LINKS.join(" ")),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let packages = step
            .inputs
            .get("installs")
            .ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: "a step with nothing to install, which the planner does not produce"
                    .to_owned(),
            })?;
        apt::install(
            build,
            &Request {
                packages: packages.split_whitespace().map(str::to_owned).collect(),
            },
        )
    }
}
