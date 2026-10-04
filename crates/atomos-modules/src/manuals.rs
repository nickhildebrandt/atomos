// SPDX-License-Identifier: Apache-2.0

//! `manuals` — the documentation in the image is documentation somebody can
//! read.
//!
//! The base image strips the manual pages out of every package it installs, and
//! this project stopped inheriting that decision ([Q-055](../../../docs/QUESTIONS.md)):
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
//!
//! The index itself is not shipped either. It is built inside the build sandbox,
//! it is a database of inode numbers and timestamps of a tree that will not
//! exist again, and `man` finds a page without it.

use atomos_config::Config;
use atomos_modulekit::{Build, Error, Generated, Module, Step};

use crate::apt::{self, Request};
use crate::{packages, systemd, systemfile};

/// The name the configuration and the build log use.
pub const ID: &str = "manuals";

/// What reads a manual page.
const PACKAGE: &str = "man-db";

/// The timer that rebuilds an index nothing changes.
const REFRESH: (&str, &str) = ("man-db.timer", "timers.target");

/// Make the documentation readable.
///
/// The interface other modules call (§5a), though nothing needs to today: this
/// module's own step is the whole of it.
///
/// # Errors
///
/// Whatever the package step said.
pub fn readable(build: &mut Build<'_>) -> Result<(), Error> {
    apt::install(
        build,
        &Request {
            packages: vec![PACKAGE.to_owned()],
        },
    )?;
    systemd::disable(build.image, REFRESH.0, REFRESH.1)?;
    Ok(())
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
        // After everything that installs software, so that the pages of every
        // package in the image are there before anything would index them --
        // and after the package module for the ordinary reason.
        &[systemfile::ID, systemd::ID, apt::ID, packages::ID]
    }

    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        // Not a field, and not conditional: §11b. A machine where the
        // documentation cannot be read is not a machine this project builds,
        // and an option for it would be an option somebody turns off to save
        // four megabytes and regrets at three in the morning.
        Ok(vec![Step::new(ID, "make the manual pages readable")])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        readable(build)
    }
}
