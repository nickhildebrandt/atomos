// SPDX-License-Identifier: Apache-2.0

//! `keyboard` — what the keys mean.
//!
//! One file under two names, because a Linux system has two keyboards: the
//! text console has a keymap and everything else uses an X11 layout. Debian
//! settles that by making `/etc/vconsole.conf`, which systemd reads, a link to
//! `/etc/default/keyboard`, which console-setup reads — so both spellings live
//! in one file and there is one thing to change.
//!
//! **That link is not ours to disagree with.** This module used to write a
//! *file* at `/etc/vconsole.conf`, and Debian's
//! `/usr/lib/tmpfiles.d/debian.conf` carries
//! `L+ /etc/vconsole.conf - - - - default/keyboard` — an `L+` removes whatever
//! is there first, and `systemd-tmpfiles --create` runs on every package
//! install through a dpkg trigger. So the file survived until the next package
//! and then quietly became a link, and the keymap written in it was gone.
//! Found by looking at a built image, and the same shape as
//! [Q-044](../../../docs/QUESTIONS.md).
//!
//! Now the module writes what Debian points *at*, and writes the link itself
//! so that our tree and the trigger agree byte for byte: the same arrangement
//! [`crate::locale`] already had for `/etc/default/locale`.
//!
//! ## Nothing loads it yet
//!
//! Writing the layout down and applying it are two things, and the second is
//! not built: `systemd-vconsole-setup.service` is not in Debian's systemd
//! package, and nothing else in the image can read a keymap. So the console
//! keeps the kernel's built-in layout, the claims about this stay at level one
//! and say so, and who should apply it is
//! [Q-045](../../../docs/QUESTIONS.md) — it is a choice between a package and
//! a unit of our own, with a hardening question attached to the second.
//!
//! [§11c]: ../../../CONTRIBUTING.md

use atomos_config::Config;
use atomos_config::schema::System;
use atomos_modulekit::{Build, Error, Module, Step};

use crate::systemfile::{self, SystemFile, SystemLink};

/// The name the configuration and the build log use.
pub const ID: &str = "keyboard";

/// The one file, which console-setup and `localectl` read.
const KEYBOARD: &str = "/etc/default/keyboard";

/// And the name systemd reads it under.
const VCONSOLE: &str = "/etc/vconsole.conf";

/// The module.
#[derive(Debug)]
pub struct Keyboard;

impl Module for Keyboard {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        &[systemfile::ID]
    }

    fn steps(&self, config: &Config) -> Result<Vec<Step>, Error> {
        let default = System::default();
        let layout = config
            .system
            .as_ref()
            .unwrap_or(&default)
            .keyboard_or_default();

        Ok(vec![
            Step::new(ID, format!("lay the keyboard out as {layout}")).with("keyboard", layout),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let rootfs = &mut *build.image;

        let Some(layout) = step.inputs.get("keyboard") else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with no keyboard in it, which the planner does not produce"
                    .to_owned(),
            });
        };

        // The quotes are part of the format: console-setup sources this file
        // as a shell fragment. BACKSPACE=guess is what Debian's own installer
        // writes and what makes the key do what the terminal expects. KEYMAP
        // is systemd's spelling of the same fact, and it is in this file
        // because this is the file systemd is pointed at.
        systemfile::install(
            rootfs,
            &SystemFile {
                path: KEYBOARD.to_owned(),
                contents: format!(
                    "XKBMODEL=\"pc105\"\nXKBLAYOUT=\"{layout}\"\nXKBVARIANT=\"\"\n\
                     XKBOPTIONS=\"\"\nBACKSPACE=\"guess\"\nKEYMAP={layout}"
                ),
                because: "system.keyboard".to_owned(),
            },
        )?;

        // Relative and in the same directory, which is exactly what Debian's
        // own tmpfiles rule writes: agreeing with it means nothing has to win.
        systemfile::link(
            rootfs,
            &SystemLink {
                path: VCONSOLE.to_owned(),
                target: "default/keyboard".to_owned(),
                because: "system.keyboard, under the name systemd reads it".to_owned(),
            },
        )
    }
}
