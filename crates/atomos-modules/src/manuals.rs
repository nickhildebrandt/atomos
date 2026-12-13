// SPDX-License-Identifier: Apache-2.0

//! `manuals` — the documentation in the image is documentation somebody can
//! read.
//!
//! Docker's slim Debian images strip the manual pages out of every package
//! they install, and this project never took that decision over ([Q-055](../../../docs/QUESTIONS.md)):
//! **an atomos machine is one where `man nft` works** for somebody sitting at
//! the console at three in the morning, with no network and no second machine to
//! look things up on.
//!
//! Which takes two halves. The pages are kept by
//! [the package module's own configuration](crate::apt), and something has to
//! read them — `man` is a program, and a machine with the pages and no reader
//! has the cost of both and the use of neither.
//!
//! ## What it costs, and what is not paid
//!
//! `man-db` brings `groff` for formatting, which is a few megabytes. What it
//! also brings is a **daily timer** that rebuilds its index, and that is off:
//! the pages in a read-only image do not change between boots, so the only thing
//! a nightly run could do is write a fresh copy of the same index into a RAM
//! overlay (§12a — whether a shipped unit starts is this project's decision).
//! The package facility takes back what `man-db`'s script enabled, as it does
//! for every package (Q-398), and this module does not enable it again.
//!
//! The index itself is not shipped either. It is built inside the build sandbox,
//! it is a database of inode numbers and timestamps of a tree that will not
//! exist again, and `man` finds a page without it.

use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};

/// The name the configuration and the build log use.
pub const ID: &str = "manuals";

/// What reads a manual page.
const PACKAGE: &str = "man-db";

/// The timer that rebuilds an index nothing changes: off, as the package
/// facility leaves every unit a package's script enabled (Q-398), and named
/// so that a build that leaves it disabled says this module decided it.
const REFRESH: &str = "man-db.timer";

/// Make the documentation readable: the reader, and its timer off.
fn readable(build: &mut Build<'_>) -> Result<(), Error> {
    apt::install(
        build,
        &Request {
            packages: vec![PACKAGE.to_owned()],
        },
    )
}

/// The module.
#[derive(Debug)]
pub struct Manuals;

impl Module for Manuals {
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
        // The conventions it writes through have to be registered, or the
        // declaration that this module calls them is only a comment. Where its
        // steps run is worked out from what they read and write (Q-106).
        &[apt::ID]
    }

    fn package_units(&self) -> &'static [&'static str] {
        &[REFRESH]
    }

    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        // Not a field, and not conditional: §11b. A machine where the
        // documentation cannot be read is not a machine this project builds,
        // and an option for it would be an option somebody turns off to save
        // four megabytes and regrets at three in the morning.
        Ok(vec![apt::installing(
            Step::new(
                ID,
                "Install manual page viewer (man-db)",
                crate::limits::INSTALLS,
            ),
            [PACKAGE],
        )])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        readable(build)
    }
}
