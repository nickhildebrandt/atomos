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
//! `man-db` brings `groff` for formatting, which is a few megabytes. What its
//! package also brings is a **daily timer** that rebuilds its index, and that
//! is not in the image: the pages in a read-only image do not change between
//! boots, so the only thing a nightly run could do is write a fresh copy of
//! the same index into a RAM overlay (§12a -- whether a shipped unit starts is
//! this project's decision). dpkg leaves the timer and its service out of the
//! package as it unpacks it, by [the package module's own configuration](crate::apt),
//! so there is nothing for the image's preset to decide.
//!
//! The index itself is not shipped either. It is built inside the build sandbox,
//! it is a database of inode numbers and timestamps of a tree that will not
//! exist again, and `man` finds a page without it.
//!
//! Nor is it built over and over for nothing. `man-db`'s trigger rebuilds the
//! index after every later install that brings a page -- a third to two thirds
//! of a second each time, thirteen times in a desktop's build -- and the
//! package module empties it again after each. Debian has the switch for
//! exactly this, the debconf answer `man-db/auto-update`, which `man-db`
//! keeps as a file its trigger reads, `/var/lib/man-db/auto-update`; taken out once the
//! reader is installed, the trigger says it builds nothing, and nothing is
//! built.

use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("manuals");

/// What reads a manual page.
const PACKAGE: &str = "man-db";

/// `man-db`'s own record of its debconf answer `man-db/auto-update`: its
/// script writes the file where the answer is yes, Debian's default, and its
/// trigger rebuilds the index only where the file is there -- Debian's
/// interface for keeping package builds from building it (Debian bug
/// #554914). No package ships it, and nothing else reads it.
const AUTO_UPDATE: &str = "/var/lib/man-db/auto-update";

/// Make the documentation readable: the reader, and no index built during
/// the build that the package module would only empty again. That Debian's
/// `man-db` still writes [`AUTO_UPDATE`], and that its trigger builds no index
/// once the file is taken out, is held by the real install of the package
/// tests' owners check.
fn readable(build: &mut Build<'_>) -> Result<(), Error> {
    apt::install(build, &Request::of([PACKAGE])?)?;
    build
        .image
        .remove(AUTO_UPDATE)
        .map_err(taking_out(AUTO_UPDATE))?;
    Ok(())
}

/// What the tree refused while `path` was taken out, as this module's error.
fn taking_out(path: &'static str) -> impl FnOnce(atomos_modulekit::rootfs::Error) -> Error {
    move |source| Error::tree(ID, format!("taking {path} out"), source)
}

/// The module.
#[derive(Debug)]
pub struct Manuals;

impl Module for Manuals {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The conventions it writes through have to be registered, or the
        // declaration that this module calls them is only a comment. Where its
        // steps run is worked out from what they read and write (Q-106).
        &[apt::ID]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Manuals {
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
