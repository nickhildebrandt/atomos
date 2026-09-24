// SPDX-License-Identifier: Apache-2.0

//! `keyboard` — what the keys mean.
//!
//! Two files, because a Linux system has two keyboards: the text console has a
//! keymap and everything else uses an X11 layout, and they are configured in
//! different places by different things.
//!
//! | File | Read by | For |
//! | --- | --- | --- |
//! | `/etc/vconsole.conf` | systemd, at boot | The text console |
//! | `/etc/default/keyboard` | Debian's console-setup, and `localectl` | Everything with a graphical stack |
//!
//! This is not [§11c] being broken: it is one fact written into two formats by
//! **one module**, which is what the rule is for. Nothing else writes either
//! file, and a machine whose console and desktop disagree about the keyboard
//! is the thing the rule exists to prevent.
//!
//! A machine reached only over SSH needs neither, and gets them anyway — the
//! one time somebody stands in front of it with a screen is the one time
//! getting this wrong is expensive.
//!
//! [§11c]: ../../../CONTRIBUTING.md

use atomos_config::Config;
use atomos_config::schema::System;
use atomos_modulekit::{Build, Error, Module, Step};

use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "keyboard";

/// What systemd reads for the text console.
const VCONSOLE: &str = "/etc/vconsole.conf";

/// What console-setup and `localectl` read for everything else.
const KEYBOARD: &str = "/etc/default/keyboard";

/// The module.
#[derive(Debug)]
pub struct Keyboard;

impl Module for Keyboard {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u32 {
        1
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

        systemfile::install(
            rootfs,
            &SystemFile {
                path: VCONSOLE.to_owned(),
                contents: format!("KEYMAP={layout}"),
                because: "system.keyboard".to_owned(),
            },
        )?;

        // The quotes are part of the format: console-setup sources this file
        // as a shell fragment. BACKSPACE=guess is what Debian's own installer
        // writes and what makes the key do what the terminal expects.
        systemfile::install(
            rootfs,
            &SystemFile {
                path: KEYBOARD.to_owned(),
                contents: format!(
                    "XKBMODEL=\"pc105\"\nXKBLAYOUT=\"{layout}\"\nXKBVARIANT=\"\"\n\
                     XKBOPTIONS=\"\"\nBACKSPACE=\"guess\""
                ),
                because: "system.keyboard".to_owned(),
            },
        )
    }
}
