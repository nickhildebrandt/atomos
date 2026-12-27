// SPDX-License-Identifier: Apache-2.0

//! `openssl` -- the machine's one OpenSSL configuration (the cryptography
//! standard's section 3.5, roadmap M4.25).
//!
//! Every image carries OpenSSL -- systemd links it -- and every program on
//! a machine that speaks TLS through it reads one file as it starts:
//! `openssl.cnf`, whose `system_default` section every TLS context the
//! program makes starts from. This module writes that file, once, for every
//! image, from the policy: TLS 1.3 at the least, its two suites of 256 bits
//! and the groups every client of atomos's offers, the hybrid first
//! (`atomos_cryptography::tls::system`). A program that says its own
//! version, suites or groups keeps what it said -- atomos's own clients and
//! servers, and a connection declared to need TLS 1.2 -- and one that says
//! nothing, Unbound asking its resolvers among them (its `unbound.conf(5)`
//! names no option for the groups it offers, at 1.26.3), is held to
//! the standard rather than to OpenSSL's defaults, which a release may
//! change and which take `ffdhe2048` and the suites of 128 bits.
//!
//! ## What this module decides, and no caller can
//!
//! - **One file, for every program.** No program is given another policy:
//!   a unit that would name another file or another directory of providers
//!   or engines is refused as the unit builder makes it
//!   ([`atomos_program_manifest::Variable`]), and a file of the configuration that
//!   would replace this one is refused where it is read
//!   (`atomos_config::schema::files`).
//! - **Where OpenSSL looks.** [`CONFIGURATION`], where OpenSSL's own install
//!   lays it (`--openssldir=/etc/ssl`) and Debian's `openssl` package does;
//!   and [`DEBIAN_S_LINK`], where Debian's `libssl` reads it (its
//!   `OPENSSLDIR`, `/usr/lib/ssl`), a link to it as that package makes one
//!   -- so that the file is read whether or not the image holds the package.
//!   dpkg unpacks neither ([`crate::apt`]'s `path-exclude`s): no package
//!   step can take the policy back, whichever module installs it when.
//! - **No provider.** The file activates none and includes no other file: a
//!   provider activated here is loaded into every program on the machine,
//!   where the legacy provider is loaded in a library context of its own
//!   by the two programs the rulings name (`docs/build/recipes.md`).

use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::step::Step;

use crate::apt;
use crate::systemfile::{self, SystemFile, SystemLink};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("openssl");

/// The machine's OpenSSL configuration, where OpenSSL's own install and
/// Debian's `openssl` package lay it.
pub const CONFIGURATION: &str = "/etc/ssl/openssl.cnf";

/// Where Debian's `libssl` reads its configuration: `openssl.cnf` in its
/// `OPENSSLDIR`, `/usr/lib/ssl`, which Debian's `openssl` package makes a
/// link to [`CONFIGURATION`].
pub const DEBIAN_S_LINK: &str = "/usr/lib/ssl/openssl.cnf";

/// The module.
#[derive(Debug)]
pub struct OpenSsl;

impl Module for OpenSsl {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The root first, which the files are written into, and the
        // conventions they are written through.
        &[systemfile::ID, apt::ID]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for OpenSsl {
    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        Ok(vec![
            Step::new(
                ID,
                "Hold every program's TLS to the cryptography standard",
                crate::limits::WRITES,
            )
            .writes(Place::path(CONFIGURATION))
            .writes(Place::path(DEBIAN_S_LINK)),
        ])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        systemfile::install(
            build.image,
            &SystemFile {
                path: CONFIGURATION.to_owned(),
                contents: atomos_cryptography::tls::system::configuration(),
                because: "the TLS every program that speaks it through OpenSSL starts from: TLS \
                          1.3, its suites of 256 bits and the hybrid group first (the \
                          cryptography standard, section 3.5)"
                    .to_owned(),
            },
        )?;
        systemfile::link(
            build.image,
            &SystemLink {
                path: DEBIAN_S_LINK.to_owned(),
                target: CONFIGURATION.to_owned(),
                because: "where Debian's libssl reads the machine's OpenSSL configuration"
                    .to_owned(),
            },
        )
    }
}
